using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using DomainDetective.Monitoring;
using Xunit;

namespace DomainDetective.Tests;

public sealed class TestMonitorReliability {
    private static readonly TimeSpan Fast = TimeSpan.FromMilliseconds(20);

    [Theory]
    [InlineData("dns")]
    [InlineData("bgp")]
    public async Task StopCancelsTheRunningCheck(string kind) {
        var entered = Signal<CancellationToken>();
        async Task Hold(CancellationToken token) {
            entered.TrySetResult(token);
            await Task.Delay(Timeout.Infinite, token);
        }
        var dns = new DnsPropagationMonitor { QueryOverride = async (_, token) => { await Hold(token); return new List<DnsPropagationResult>(); } };
        var bgp = new BgpPrefixMonitor { QueryOverride = async token => { await Hold(token); return new Dictionary<string, int>(); } };

        if (kind == "dns") { dns.Start(); } else { bgp.Start(); }
        CancellationToken observed = await Within(entered.Task);
        if (kind == "dns") { dns.Stop(); } else { bgp.Stop(); }

        Assert.True(observed.IsCancellationRequested);
    }

    [Fact]
    public async Task AFailedCheckDoesNotEndTheMonitor() {
        int calls = 0;
        var third = Signal<bool>();
        var errors = new List<Exception>();
        var monitor = new DnsPropagationMonitor {
            Interval = Fast,
            OnError = error => { errors.Add(error); throw new InvalidOperationException("handler failed"); },
            QueryOverride = (_, _) => {
                int call = Interlocked.Increment(ref calls);
                if (call == 3) { third.TrySetResult(true); }
                // a timeout inside the check is a failure too, not a request to stop
                return call == 1 ? throw new IOException("lookup failed")
                    : call == 2 ? throw new TaskCanceledException("timed out")
                    : Task.FromResult(new List<DnsPropagationResult>());
            }
        };
        monitor.Start();
        try { await Within(third.Task); } finally { await monitor.StopAsync(); }
        Assert.Collection(errors, error => Assert.IsType<IOException>(error), error => Assert.IsType<TaskCanceledException>(error));
        Assert.False(monitor.IsRunning);
    }

    [Fact]
    public async Task LastErrorShowsWhyTheMostRecentRunFailed() {
        var reported = Signal<Exception>();
        var monitor = new BgpPrefixMonitor { Interval = TimeSpan.FromHours(1), OnError = error => reported.TrySetResult(error), QueryOverride = _ => throw new IOException("lookup failed") };
        monitor.Start();
        Assert.Same(await Within(reported.Task), monitor.LastError);
        await monitor.StopAsync();
    }

    [Fact]
    public async Task AFailedSchedulerRunDoesNotEndTheScheduler() {
        int calls = 0;
        var second = Signal<bool>();
        MonitorScheduler scheduler = Scheduler(new Recorder());
        scheduler.Interval = Fast;
        scheduler.SummaryOverride = _ => {
            if (Interlocked.Increment(ref calls) == 1) { throw new IOException("lookup failed"); }
            second.TrySetResult(true);
            return Task.FromResult(new DomainSummary());
        };
        scheduler.Start();
        try { await Within(second.Task); } finally { await scheduler.StopAsync(); }
    }

    [Fact]
    public async Task AnAlertHandlerCanStopItsOwnMonitor() {
        var stopped = Signal<bool>();
        DnsPropagationMonitor monitor = null!;
        monitor = new DnsPropagationMonitor { QueryOverride = (_, _) => Task.FromResult(Answers("192.0.2.1", "192.0.2.2")) };
        monitor.UseCustom((_, _) => { monitor.Stop(); stopped.TrySetResult(true); return Task.CompletedTask; });
        monitor.Start();
        await Within(stopped.Task);
    }

    [Fact]
    public async Task PropagationAlertsOncePerDiscrepancyAndWhenItEnds() {
        var recorder = new Recorder();
        var answers = Answers("192.0.2.1", "192.0.2.2");
        var monitor = new DnsPropagationMonitor { Domain = "example.com", Notifier = recorder, QueryOverride = (_, _) => Task.FromResult(answers) };

        recorder.Failure = new IOException("webhook down");
        await Assert.ThrowsAsync<IOException>(() => monitor.RunAsync());
        recorder.Failure = null;
        await monitor.RunAsync();
        await monitor.RunAsync();
        Assert.Contains("discrepancy", Assert.Single(recorder.Messages));

        // one server that stopped answering does not prove that the servers agree
        answers = Answers("192.0.2.1");
        await monitor.RunAsync();
        Assert.Single(recorder.Messages);

        // nor does it when the servers that still answer agree
        answers = Answers("192.0.2.1", "192.0.2.1", "192.0.2.2");
        await monitor.RunAsync();
        answers[2] = new DnsPropagationResult { Server = answers[2].Server, RecordType = answers[2].RecordType, Success = false };
        await monitor.RunAsync();
        Assert.Single(recorder.Messages);

        answers = Answers("192.0.2.2", "192.0.2.2");
        await monitor.RunAsync();
        await monitor.RunAsync();
        Assert.Equal(2, recorder.Messages.Count);
        Assert.Contains("consistent", recorder.Messages[1]);
    }

    [Fact]
    public async Task PropagationCountsAServerWithoutTheRecord() {
        var recorder = new Recorder();
        var answers = Answers("192.0.2.1", "192.0.2.2");
        var monitor = new DnsPropagationMonitor { Domain = "example.com", Notifier = recorder, QueryOverride = (_, _) => Task.FromResult(answers) };
        await monitor.RunAsync();

        // the second server lost the record, so its earlier answer no longer counts
        answers = Answers("192.0.2.2", "192.0.2.2");
        answers[1] = WithoutRecord(answers[1]);
        await monitor.RunAsync();
        Assert.Single(recorder.Messages);

        answers[0] = WithoutRecord(answers[0]);
        await monitor.RunAsync();
        Assert.Equal(2, recorder.Messages.Count);

        static DnsPropagationResult WithoutRecord(DnsPropagationResult answer) =>
            new() { Server = answer.Server, RecordType = answer.RecordType, Success = false, Status = DnsClientX.DnsResponseCode.NXDomain };
    }

    [Fact]
    public async Task PropagationStartsAfreshForAnotherDomain() {
        var recorder = new Recorder();
        var answers = Answers("192.0.2.1", "192.0.2.2");
        var monitor = new DnsPropagationMonitor { Domain = "example.com", Notifier = recorder, QueryOverride = (_, _) => Task.FromResult(answers) };
        await monitor.RunAsync();
        monitor.Domain = "example.net";
        await monitor.RunAsync();
        Assert.Equal(2, recorder.Messages.Count);
        Assert.Contains("discrepancy for example.net", recorder.Messages[1]);

        monitor.Domain = "example.org";
        answers = Answers("192.0.2.1", "192.0.2.1");
        await monitor.RunAsync();
        Assert.Equal(2, recorder.Messages.Count);
    }

    [Fact]
    public async Task WebhooksOnOneHostDoNotShareCookies() {
        using var server = new StatusServer { Headers = "Set-Cookie: tenant=one; Path=/\r\n" };
        await NotificationSenderFactory.CreateWebhook(server.Url + "one").SendAsync("message");
        await NotificationSenderFactory.CreateWebhook(server.Url + "two").SendAsync("message");
        Assert.Contains("POST /two", server.LastRequest);
        Assert.DoesNotContain("tenant=one", server.LastRequest);
    }

    [Fact]
    public async Task WebhookWaitsUntilTheRequestedDate() {
        using var server = new StatusServer { Status = 429, Headers = $"Retry-After: {DateTimeOffset.UtcNow.AddSeconds(5):R}\r\n" };
        server.AfterRequest = () => server.Status = 200;
        var clock = System.Diagnostics.Stopwatch.StartNew();
        await NotificationSenderFactory.CreateWebhook(server.Url).SendAsync("message");
        // the header has whole seconds; without it the retry comes after one second
        Assert.InRange(clock.Elapsed.TotalSeconds, 2.5, 30);
    }

    [Fact]
    public async Task ANotifierThatIsSetLaterStillGetsTheCertificateWarning() {
        var recorder = new Recorder();
        MonitorScheduler scheduler = Scheduler(recorder);
        scheduler.CertificateOverride = _ => Task.FromResult(new CertificateMonitor.Entry { ExpiryDate = new DateTime(2020, 1, 1, 0, 0, 0, DateTimeKind.Utc), Expired = true, Analysis = new CertificateAnalysis() });
        scheduler.Notifier = null;
        await scheduler.RunAsync();
        scheduler.Notifier = recorder;
        await scheduler.RunAsync();
        await scheduler.RunAsync();
        Assert.Contains("expired", Assert.Single(recorder.Messages));
    }

    [Fact]
    public async Task UptimeAlertsOnChangeAndRetriesAFailedAlert() {
        using var server = new StatusServer { Status = 503 };
        var recorder = new Recorder { Failure = new IOException("webhook down") };
        int probes = 0;
        var target = 0;
        var reached = Signal<bool>();
        using var monitor = new UptimeMonitor(new[] { server.Url }, Fast) {
            Notifier = recorder,
            SlowTtfbMsThreshold = int.MaxValue,
            OnAny = (_, _, _) => {
                if (Interlocked.Increment(ref probes) >= Volatile.Read(ref target)) { reached.TrySetResult(true); }
                return Task.CompletedTask;
            }
        };
        async Task ProbeMoreAsync() {
            reached = Signal<bool>();
            Volatile.Write(ref target, Volatile.Read(ref probes) + 4);
            await Within(reached.Task);
        }

        monitor.Start();
        await ProbeMoreAsync();
        recorder.Failure = null;
        await ProbeMoreAsync();
        Assert.Contains("DOWN", Assert.Single(recorder.Snapshot()));

        server.Status = 200;
        await ProbeMoreAsync();
        await monitor.StopAsync();
        Assert.Equal(2, recorder.Messages.Count);
        Assert.Contains("UP", recorder.Messages[1]);
    }

    [Fact]
    public async Task ASiteThatHangsDoesNotDelayAlertsAboutOthers() {
        using var server = new StatusServer { Status = 503 };
        var silent = new TcpListener(IPAddress.Loopback, 0);
        silent.Start();
        try {
            string hanging = $"http://127.0.0.1:{((IPEndPoint)silent.LocalEndpoint).Port}/";
            var alerted = Signal<string>();
            using var monitor = new UptimeMonitor(new[] { hanging, server.Url }, TimeSpan.FromHours(1)) {
                Notifier = NotificationSenderFactory.CreateCustom((message, _) => { alerted.TrySetResult(message); return Task.CompletedTask; })
            };
            monitor.Start();
            Assert.Contains(server.Url, await Within(alerted.Task));
            Task stopping = monitor.StopAsync();
            Assert.Same(stopping, await Task.WhenAny(stopping, Task.Delay(TimeSpan.FromSeconds(10))));

            var probe = new UptimeProbeAnalysis { Timeout = TimeSpan.FromMilliseconds(200) };
            await probe.ProbeAsync(hanging);
            Assert.False(probe.Success);
        } finally {
            silent.Stop();
        }
    }

    [Fact]
    public async Task ASnapshotThatCannotBeSavedDoesNotHideAnOutage() {
        using var server = new StatusServer { Status = 503 };
        string directory = Path.Combine(Path.GetTempPath(), "dd-uptime-" + Guid.NewGuid().ToString("N"));
        var alerted = Signal<bool>();
        using var monitor = new UptimeMonitor(new[] { server.Url }, TimeSpan.FromHours(1), directory) {
            Notifier = NotificationSenderFactory.CreateCustom((_, _) => { alerted.TrySetResult(true); return Task.CompletedTask; })
        };
        Directory.Delete(directory);
        monitor.Start();
        await Within(alerted.Task);
        await monitor.StopAsync();
    }

    [Fact]
    public async Task WebhookRetriesTemporaryFailuresAndReportsRejection() {
        using var server = new StatusServer { Status = 503 };
        server.AfterRequest = () => server.Status = 200;
        await NotificationSenderFactory.CreateWebhook(server.Url).SendAsync("message");
        Assert.Equal(2, server.Requests);

        server.AfterRequest = null;
        server.Status = 404;
        var error = await Assert.ThrowsAnyAsync<Exception>(() => NotificationSenderFactory.CreateWebhook(server.Url + "secret-token").SendAsync("message"));
        Assert.Equal(3, server.Requests);
        Assert.Contains("404", error.Message);
        Assert.DoesNotContain("secret-token", error.ToString());
    }

    [Theory]
    [InlineData("hooks.example.com/abc")]
    [InlineData("ftp://example.com/abc")]
    public void AWebhookThatCanNeverWorkIsRejectedAtOnce(string url) =>
        Assert.Throws<ArgumentException>(() => NotificationSenderFactory.CreateWebhook(url));

    [Fact]
    public async Task CertificateAlertsComeOncePerStageAndNeverWithoutACertificate() {
        var recorder = new Recorder();
        MonitorScheduler scheduler = Scheduler(recorder);
        DateTime expiry = DateTime.MinValue;
        bool expired = false;
        scheduler.CertificateOverride = _ => Task.FromResult(new CertificateMonitor.Entry { ExpiryDate = expiry, Expired = expired, Analysis = new CertificateAnalysis() });

        await scheduler.RunAsync();
        Assert.Empty(recorder.Messages);

        expiry = DateTime.UtcNow.AddDays(20);
        await scheduler.RunAsync();
        await scheduler.RunAsync();
        Assert.Single(recorder.Messages);

        expiry = DateTime.UtcNow.AddDays(5);
        await scheduler.RunAsync();
        await scheduler.RunAsync();
        Assert.Equal(2, recorder.Messages.Count);

        expired = true;
        await scheduler.RunAsync();
        await scheduler.RunAsync();
        Assert.Equal(3, recorder.Messages.Count);
        Assert.Contains("expired", recorder.Messages[2]);
    }

    [Fact]
    public async Task OneFailedCheckDoesNotHideTheOtherAlerts() {
        var recorder = new Recorder();
        MonitorScheduler scheduler = Scheduler(recorder);
        scheduler.SummaryOverride = _ => throw new IOException("lookup failed");
        scheduler.CertificateOverride = _ => Task.FromResult(new CertificateMonitor.Entry { ExpiryDate = DateTime.UtcNow.AddDays(5), Analysis = new CertificateAnalysis() });

        await Assert.ThrowsAsync<IOException>(() => scheduler.RunAsync());
        Assert.Single(recorder.Messages);
    }

    [Fact]
    public async Task FailedLookupsAreNotReportedAsChanges() {
        var recorder = new Recorder();
        MonitorScheduler scheduler = Scheduler(recorder);
        var known = new DomainSummary { HasSpfRecord = true, HasDmarcRecord = true, HasMxRecord = true, ExpiryDate = "2030-01-01" };
        DomainSummary summary = known;
        scheduler.SummaryOverride = _ => Task.FromResult(summary);

        await scheduler.RunAsync();
        summary = new DomainSummary { SpfDnsQueryFailed = true, DmarcDnsQueryFailed = true, AssessedChecks = Array.Empty<HealthCheckType>(), ExpiryDate = string.Empty };
        await scheduler.RunAsync();
        summary = known;
        await scheduler.RunAsync();
        Assert.Empty(recorder.Messages);

        summary = new DomainSummary { HasDmarcRecord = true, HasMxRecord = true, ExpiryDate = "2030-01-01" };
        await scheduler.RunAsync();
        Assert.Contains("SPF", Assert.Single(recorder.Messages));
    }

    [Fact]
    public async Task BgpFirstRunIsTheBaseline() {
        var recorder = new Recorder();
        var prefixes = new Dictionary<string, int> { ["192.0.2.0/24"] = 64500 };
        var monitor = new BgpPrefixMonitor { Domain = "example.com", Notifier = recorder, QueryOverride = _ => Task.FromResult(prefixes) };
        await monitor.RunAsync();
        Assert.Empty(recorder.Messages);

        prefixes = new Dictionary<string, int> { ["192.0.2.0/24"] = 64500, ["198.51.100.0/24"] = 64501 };
        await monitor.RunAsync();
        await monitor.RunAsync();
        Assert.Contains("198.51.100.0/24", Assert.Single(recorder.Messages));
    }

    [Fact]
    public async Task BgpComparesEveryOriginAndIgnoresTheirOrder() {
        var messages = new List<string>();
        var tracker = new BgpPrefixTracker();
        Task See(params int[] origins) {
            var lookup = new BgpPrefixLookup();
            lookup.Prefixes["192.0.2.0/24"] = origins;
            return tracker.UpdateAsync("example.com", lookup, (message, _) => { messages.Add(message); return Task.CompletedTask; }, default);
        }
        await See(64500, 64501);
        await See(64501, 64500);
        Assert.Empty(messages);
        await See(64501, 64500, 64666);
        Assert.Contains("AS64666", Assert.Single(messages));
    }

    [Fact]
    public async Task BgpLookupsMissingFromTheBaselineAreNotAnnouncedLater() {
        var messages = new List<string>();
        var tracker = new BgpPrefixTracker();
        Task See(bool failed, params string[] prefixes) {
            var lookup = new BgpPrefixLookup();
            foreach (string prefix in prefixes) { lookup.Prefixes[prefix] = new[] { 64500 }; }
            if (failed) { lookup.Failures.Add(new IOException("lookup failed")); }
            return tracker.UpdateAsync("example.com", lookup, (message, _) => { messages.Add(message); return Task.CompletedTask; }, default);
        }
        await See(true, "192.0.2.0/24");
        await See(false, "192.0.2.0/24", "198.51.100.0/24");
        Assert.Empty(messages);
    }

    private static TaskCompletionSource<T> Signal<T>() => new(TaskCreationOptions.RunContinuationsAsynchronously);

    private static async Task<T> Within<T>(Task<T> task) {
        Assert.Same(task, await Task.WhenAny(task, Task.Delay(TimeSpan.FromSeconds(10))));
        return await task;
    }

    private static MonitorScheduler Scheduler(INotificationSender notifier) {
        var scheduler = new MonitorScheduler {
            Notifier = notifier,
            SummaryOverride = _ => Task.FromResult(new DomainSummary()),
            CertificateOverride = _ => Task.FromResult(new CertificateMonitor.Entry { ExpiryDate = DateTime.UtcNow.AddDays(100), Analysis = new CertificateAnalysis() }),
            BgpOverride = (_, _) => Task.FromResult(new Dictionary<string, int>())
        };
        scheduler.Domains.Add("example.com");
        return scheduler;
    }

    private static List<DnsPropagationResult> Answers(params string[] records) => records.Select((record, index) => new DnsPropagationResult {
        Server = new PublicDnsEntry { IPAddress = IPAddress.Parse($"203.0.113.{index + 1}"), Enabled = true },
        RecordType = DnsClientX.DnsRecordType.A,
        Records = new[] { record },
        Success = true
    }).ToList();

    private sealed class Recorder : INotificationSender {
        internal List<string> Messages { get; } = new();
        internal volatile Exception? Failure;
        internal string[] Snapshot() { lock (Messages) { return Messages.ToArray(); } }
        public Task SendAsync(string message, CancellationToken ct = default) {
            if (Failure is { } failure) { return Task.FromException(failure); }
            lock (Messages) { Messages.Add(message); }
            return Task.CompletedTask;
        }
    }

    private sealed class StatusServer : IDisposable {
        private readonly TcpListener _listener = new(IPAddress.Loopback, 0);
        internal volatile int Status = 200;
        internal int Requests;
        internal Action? AfterRequest;
        internal string Headers = string.Empty;
        internal volatile string LastRequest = string.Empty;
        internal string Url { get; }

        internal StatusServer() {
            _listener.Start();
            Url = $"http://127.0.0.1:{((IPEndPoint)_listener.LocalEndpoint).Port}/";
            _ = ServeAsync();
        }

        private async Task ServeAsync() {
            try {
                while (true) {
                    using TcpClient client = await _listener.AcceptTcpClientAsync().ConfigureAwait(false);
                    using NetworkStream stream = client.GetStream();
                    var text = new StringBuilder();
                    var buffer = new byte[4096];
                    int read;
                    // the test message is "message", so a POST is complete once it has arrived
                    do {
                        read = await stream.ReadAsync(buffer, 0, buffer.Length).ConfigureAwait(false);
                        text.Append(Encoding.ASCII.GetString(buffer, 0, read));
                    } while (read > 0 && text.ToString().StartsWith("POST", StringComparison.Ordinal) && !text.ToString().EndsWith("message", StringComparison.Ordinal));
                    if (text.Length == 0) { continue; }
                    byte[] reply = Encoding.ASCII.GetBytes($"HTTP/1.1 {Status} Test\r\n{Headers}Content-Length: 0\r\nConnection: close\r\n\r\n");
                    LastRequest = text.ToString();
                    Interlocked.Increment(ref Requests);
                    AfterRequest?.Invoke();
                    await stream.WriteAsync(reply, 0, reply.Length).ConfigureAwait(false);
                }
            } catch (Exception error) when (error is SocketException or ObjectDisposedException or InvalidOperationException or IOException) {
                // Closing the listener ends the test server.
            }
        }

        public void Dispose() => _listener.Stop();
    }
}
