using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using DnsClientX;

namespace DomainDetective.Monitoring;

/// <summary>
/// Schedules periodic domain analyses and issues notifications on changes.
/// </summary>
/// <para>Part of the DomainDetective project.</para>
/// <remarks>
/// The scheduler orchestrates several monitoring components and raises
/// notifications when their state changes between executions. A certificate that is
/// about to expire is reported 30, 14, 7, 3 and 1 days before and once it has expired.
/// </remarks>
public class MonitorScheduler
{
    /// <summary>Domains to monitor.</summary>
    public List<string> Domains { get; } = new();

    /// <summary>Interval between runs.</summary>
    public TimeSpan Interval { get; set; } = TimeSpan.FromHours(24);
    /// <summary>Maximum number of domains analyzed concurrently in one run.</summary>
    public int MaxDomainParallelism { get; set; } = 4;

    /// <summary>Notification sender.</summary>
    public INotificationSender? Notifier { get; set; }
    /// <summary>Optional summary provider. The scheduler cancels its wait; the provider owns any work continuing after cancellation.</summary>
    public Func<string, Task<DomainSummary>>? SummaryOverride { private get; set; }
    /// <summary>Optional certificate provider. The scheduler cancels its wait; the provider owns any work continuing after cancellation.</summary>
    public Func<string, Task<CertificateMonitor.Entry>>? CertificateOverride { private get; set; }
    /// <summary>Override BGP prefix query for testing.</summary>
    public Func<string, CancellationToken, Task<Dictionary<string, int>>>? BgpOverride { private get; set; }

    private static readonly int[] CertificateWarningDays = { 1, 3, 7, 14, 30 };
    private readonly ConcurrentDictionary<string, MonitoredState> _previous = new(StringComparer.OrdinalIgnoreCase);
    private readonly ConcurrentDictionary<string, BgpPrefixTracker> _bgp = new(StringComparer.OrdinalIgnoreCase);
    // Servers behind one name can present different certificates, so the warnings are kept for each expiry date.
    private readonly ConcurrentDictionary<(string Domain, DateTime Expiry), int> _certificateWarnings = new();
    private readonly SemaphoreSlim _runLock = new(1, 1);
    private readonly SemaphoreSlim _notifyLock = new(1, 1);
    private readonly PeriodicAnalysisLoop _periodic = new();

    /// <summary>Indicates whether the scheduler is active.</summary>
    public bool IsRunning => _periodic.IsRunning;

    /// <summary>Failure of the most recent background run, or null when it succeeded.</summary>
    public Exception? LastError => _periodic.LastError;

    /// <summary>Called when a background run fails. The monitor continues with the next run.</summary>
    public Action<Exception>? OnError
    {
        get => _periodic.OnError;
        set => _periodic.OnError = value;
    }

    /// <summary>Starts the scheduler. A scheduler that is already running starts again.</summary>
    public void Start() => _periodic.Start(Interval, RunAsync);

    /// <summary>Cancels and drains the scheduler. Call outside callbacks of this run.</summary>
    public void Stop() => StopAsync().GetAwaiter().GetResult();

    /// <summary>Cancels and drains the scheduler's active analyses.</summary>
    public Task StopAsync() => _periodic.StopAsync();

    /// <summary>Runs all analyses once. When some fail, the others still complete before the failures are thrown.</summary>
    public async Task RunAsync(CancellationToken ct = default)
    {
        if (!await _runLock.WaitAsync(0, ct))
        {
            return;
        }

        try
        {
            var domains = Domains
                .Where(domain => !string.IsNullOrWhiteSpace(domain))
                .Distinct(StringComparer.OrdinalIgnoreCase)
                .ToList();
            if (domains.Count == 0)
            {
                return;
            }

            var parallelism = Math.Max(1, MaxDomainParallelism);
            var gate = new SemaphoreSlim(parallelism, parallelism);
            var tasks = new List<Task>(domains.Count);
            var failures = new ConcurrentQueue<Exception>();
            var schedulingCanceled = false;
            try
            {
                foreach (var domain in domains)
                {
                    try
                    {
                        ct.ThrowIfCancellationRequested();
                        await gate.WaitAsync(ct).ConfigureAwait(false);
                    }
                    catch (OperationCanceledException) when (ct.IsCancellationRequested)
                    {
                        schedulingCanceled = true;
                        break;
                    }

                    tasks.Add(ProcessDomainAsync(domain));
                }

                if (tasks.Count > 0)
                {
                    await Task.WhenAll(tasks).ConfigureAwait(false);
                }
            }
            finally
            {
                gate.Dispose();
            }

            if (schedulingCanceled)
            {
                ct.ThrowIfCancellationRequested();
            }

            PeriodicAnalysisLoop.ThrowIfAny(failures);

            async Task ProcessDomainAsync(string domain)
            {
                try
                {
                    await RunDomainAsync(domain, failures, ct).ConfigureAwait(false);
                }
                finally
                {
                    gate.Release();
                }
            }
        }
        finally
        {
            _runLock.Release();
        }
    }

    private async Task RunDomainAsync(string domain, ConcurrentQueue<Exception> failures, CancellationToken ct)
    {
        foreach (Func<string, CancellationToken, Task> check in new Func<string, CancellationToken, Task>[] { WatchSummaryAsync, WatchCertificateAsync, WatchPrefixesAsync })
        {
            ct.ThrowIfCancellationRequested();
            try
            {
                await check(domain, ct).ConfigureAwait(false);
            }
            catch (Exception error) when (!ct.IsCancellationRequested)
            {
                failures.Enqueue(error);
            }
        }
    }

    private async Task WatchSummaryAsync(string domain, CancellationToken ct)
    {
        var summary = SummaryOverride != null
            ? await SummaryOverride(domain).WaitWithCancellation(ct).ConfigureAwait(false)
            : await BuildSummaryAsync(domain, ct).ConfigureAwait(false);

        ct.ThrowIfCancellationRequested();
        _previous.TryGetValue(domain, out var previous);
        var current = MonitoredState.From(summary, previous);
        string changes = previous == null ? string.Empty : string.Join(", ", current.ChangesSince(previous));
        if (changes.Length > 0)
        {
            await SendNotificationAsync($"Changes detected for {domain}: {changes}", ct).ConfigureAwait(false);
        }
        ct.ThrowIfCancellationRequested();
        _previous[domain] = current;
    }

    private async Task WatchCertificateAsync(string domain, CancellationToken ct)
    {
        var cert = CertificateOverride != null
            ? await CertificateOverride(domain).WaitWithCancellation(ct).ConfigureAwait(false)
            : await CheckCertificateAsync(domain, ct).ConfigureAwait(false);

        ct.ThrowIfCancellationRequested();
        if (!cert.Expired && cert.ExpiryDate == DateTime.MinValue)
        {
            // No certificate was received, which says nothing about its dates.
            return;
        }

        double daysLeft = (cert.ExpiryDate.ToUniversalTime() - DateTime.UtcNow).TotalDays;
        bool expired = cert.Expired || daysLeft <= 0;
        int stage = expired ? 0 : CertificateWarningDays.FirstOrDefault(days => daysLeft <= days);
        if (!expired && stage == 0)
        {
            return;
        }

        var warning = (domain.ToLowerInvariant(), cert.ExpiryDate);
        // Without a notifier nobody was told, so one that is set later still gets the warning.
        var notifier = Notifier;
        if (notifier == null || (_certificateWarnings.TryGetValue(warning, out int reported) && reported <= stage))
        {
            return;
        }
        await SendNotificationAsync(expired
            ? $"Certificate expired for {domain}"
            : $"Certificate for {domain} expires on {cert.ExpiryDate:yyyy-MM-dd}", notifier, ct).ConfigureAwait(false);
        _certificateWarnings[warning] = stage;
    }

    private async Task WatchPrefixesAsync(string domain, CancellationToken ct)
    {
        BgpPrefixLookup prefixes = BgpOverride != null
            ? BgpPrefixLookup.From(await BgpOverride(domain, ct).ConfigureAwait(false))
            : await BgpPrefixMonitor.QueryPrefixesAsync(domain, ct).ConfigureAwait(false);
        ct.ThrowIfCancellationRequested();
        await _bgp.GetOrAdd(domain, static _ => new BgpPrefixTracker()).UpdateAsync(domain, prefixes, SendNotificationAsync, ct).ConfigureAwait(false);
        PeriodicAnalysisLoop.ThrowIfAny(prefixes.Failures);
    }

    private Task SendNotificationAsync(string message, CancellationToken ct) =>
        Notifier is { } notifier ? SendNotificationAsync(message, notifier, ct) : Task.CompletedTask;

    private async Task SendNotificationAsync(string message, INotificationSender notifier, CancellationToken ct)
    {
        await _notifyLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            ct.ThrowIfCancellationRequested();
            await notifier.SendAsync(message, ct).ConfigureAwait(false);
            ct.ThrowIfCancellationRequested();
        }
        finally
        {
            _notifyLock.Release();
        }
    }

    /// <summary>The compared part of a summary. A value is null until its lookup has succeeded.</summary>
    private sealed record MonitoredState(bool? HasSpf, bool? HasDmarc, bool? HasMx, string? ExpiryDate)
    {
        /// <summary>A failed lookup is not a change, so the last known value stays the baseline.</summary>
        internal static MonitoredState From(DomainSummary summary, MonitoredState? previous)
        {
            bool Assessed(HealthCheckType check) => summary.AssessedChecks == null || summary.AssessedChecks.Contains(check);
            return new(
                Assessed(HealthCheckType.SPF) && !summary.SpfDnsQueryFailed ? summary.HasSpfRecord : previous?.HasSpf,
                Assessed(HealthCheckType.DMARC) && !summary.DmarcDnsQueryFailed ? summary.HasDmarcRecord : previous?.HasDmarc,
                Assessed(HealthCheckType.MX) ? summary.HasMxRecord : previous?.HasMx,
                string.IsNullOrEmpty(summary.ExpiryDate) ? previous?.ExpiryDate : summary.ExpiryDate);
        }

        internal IEnumerable<string> ChangesSince(MonitoredState previous)
        {
            foreach (var (name, before, now) in new[] { ("SPF", previous.HasSpf, HasSpf), ("DMARC", previous.HasDmarc, HasDmarc), ("MX", previous.HasMx, HasMx) })
            {
                if (before != null && before != now)
                {
                    yield return $"{name} record {(now == true ? "added" : "removed")}";
                }
            }
            if (previous.ExpiryDate != null && previous.ExpiryDate != ExpiryDate)
            {
                yield return $"domain registration expiry changed from {previous.ExpiryDate} to {ExpiryDate}";
            }
        }
    }

    private static async Task<DomainSummary> BuildSummaryAsync(string domain, CancellationToken ct)
    {
        var health = new DomainHealthCheck();
        try
        {
            await health.Verify(domain, cancellationToken: ct);
        }
        catch (DnsQueryFailureException)
        {
            // The other checks have completed, and the summary lists which ones it covers.
        }
        return health.BuildSummary();
    }

    private static async Task<CertificateMonitor.Entry> CheckCertificateAsync(string domain, CancellationToken ct)
    {
        using var monitor = new CertificateMonitor();
        await monitor.Analyze(new[] { $"https://{domain}" }, 443, new InternalLogger(), ct);
        return monitor.Results.FirstOrDefault() ?? new CertificateMonitor.Entry
        {
            Host = domain,
            Url = $"https://{domain}",
            ResolvedHost = domain,
            Scheme = Uri.UriSchemeHttps,
            Port = 443,
            Service = CertificateServiceClassifier.GuessService(Uri.UriSchemeHttps, 443),
            Analysis = new CertificateAnalysis()
        };
    }
}
