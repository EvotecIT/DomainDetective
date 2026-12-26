using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;

namespace DomainDetective.Monitoring;

/// <summary>
/// Minimal scheduler for uptime probes over HTTP(S) with optional notifications and JSON snapshots.
/// </summary>
/// <remarks>
/// The notifier gets one message when a URL goes down, becomes slow or is up again. The callbacks run for every probe,
/// one at a time. URLs are probed side by side, and one that does not answer within 30 seconds is down.
/// </remarks>
public sealed class UptimeMonitor : IDisposable
{
    private readonly List<string> _targets = new();
    private readonly PeriodicAnalysisLoop _periodic = new();
    private readonly Dictionary<string, string> _reported = new(StringComparer.Ordinal);
    private readonly object _lifecycle = new();
    private bool _disposed;
    private const int MaxParallelProbes = 8;
    private static readonly TimeSpan ProbeTimeout = TimeSpan.FromSeconds(30);
    private readonly TimeSpan _interval;
    private readonly string? _snapshotDirectory;
    /// <summary>Gets or sets the notifier value.</summary>
    public INotificationSender? Notifier { get; set; }
    /// <summary>Gets or sets the max status code ok value.</summary>
    public int MaxStatusCodeOk { get; set; } = 399;
    /// <summary>Gets or sets the min status code ok value.</summary>
    public int MinStatusCodeOk { get; set; } = 200;
    /// <summary>Gets or sets the slow ttfb ms threshold value.</summary>
    public int SlowTtfbMsThreshold { get; set; } = 2000;
    /// <summary>Gets or sets the on down value.</summary>
    public Func<DomainDetective.UptimeProbeAnalysis, CancellationToken, Task>? OnDown { get; set; }
    /// <summary>Gets or sets the on slow value.</summary>
    public Func<DomainDetective.UptimeProbeAnalysis, CancellationToken, Task>? OnSlow { get; set; }
    /// <summary>Gets or sets the on up value.</summary>
    public Func<DomainDetective.UptimeProbeAnalysis, CancellationToken, Task>? OnUp { get; set; }
    /// <summary>Gets or sets the on any value.</summary>
    public Func<DomainDetective.UptimeProbeAnalysis, string, CancellationToken, Task>? OnAny { get; set; }

    /// <summary>Initializes a new instance of the UptimeMonitor class.</summary>
    public UptimeMonitor(IEnumerable<string> urls, TimeSpan interval, string? snapshotDirectory = null)
    {
        if (urls != null) _targets.AddRange(urls);
        _interval = interval <= TimeSpan.Zero
            ? TimeSpan.FromMinutes(1)
            : interval < TimeSpan.FromMilliseconds(1) ? TimeSpan.FromMilliseconds(1) : interval;
        _snapshotDirectory = snapshotDirectory;
        if (!string.IsNullOrWhiteSpace(_snapshotDirectory)) Directory.CreateDirectory(_snapshotDirectory);
    }

    /// <summary>Indicates whether monitoring is active.</summary>
    public bool IsRunning => _periodic.IsRunning;

    /// <summary>Failure of the most recent background run, or null when it succeeded.</summary>
    public Exception? LastError => _periodic.LastError;

    /// <summary>Called when a notification, callback, snapshot or probe could not be completed. The monitor continues with the next run.</summary>
    public Action<Exception>? OnError
    {
        get => _periodic.OnError;
        set => _periodic.OnError = value;
    }

    /// <summary>Starts probing. A monitor that is already running continues.</summary>
    public void Start()
    {
        // Dispose either prevents this run or finds it and cancels it.
        lock (_lifecycle)
        {
            if (_disposed)
            {
                throw new ObjectDisposedException(nameof(UptimeMonitor));
            }
            _periodic.Start(_interval, TickAsync, _reported.Clear, restart: false);
        }
    }

    /// <summary>Requests cancellation of the current run without waiting for callbacks to finish.</summary>
    public void Stop() => _periodic.RequestStop();

    /// <summary>
    /// Cancels the current run and waits for its probe and callbacks to finish.
    /// A callback in that run should call <see cref="Stop"/> to request cancellation without
    /// waiting for itself.
    /// </summary>
    public Task StopAsync() => _periodic.StopAsync();

    private async Task TickAsync(CancellationToken cancellation)
    {
        var logger = new InternalLogger();
        var failures = new List<Exception>();
        using var slots = new SemaphoreSlim(MaxParallelProbes);
        var pending = _targets.Select(ProbeAsync).ToList();
        try
        {
            while (pending.Count > 0)
            {
                var completed = await Task.WhenAny(pending).ConfigureAwait(false);
                pending.Remove(completed);
                var (url, probe, error) = await completed.ConfigureAwait(false);
                cancellation.ThrowIfCancellationRequested();
                if (error != null)
                {
                    failures.Add(error);
                    continue;
                }
                await HandleAsync(url, probe).ConfigureAwait(false);
            }
        }
        finally
        {
            // Probes never throw, and they end promptly when the monitor stops.
            await Task.WhenAll(pending).ConfigureAwait(false);
        }
        PeriodicAnalysisLoop.ThrowIfAny(failures);

        async Task<(string Url, UptimeProbeAnalysis Probe, Exception? Error)> ProbeAsync(string url)
        {
            var probe = new UptimeProbeAnalysis { Timeout = ProbeTimeout };
            try
            {
                await slots.WaitAsync(cancellation).ConfigureAwait(false);
                try
                {
                    await probe.ProbeAsync(url, logger, cancellation).ConfigureAwait(false);
                }
                finally
                {
                    slots.Release();
                }
                return (url, probe, null);
            }
            catch (Exception error)
            {
                return (url, probe, error);
            }
        }

        async Task HandleAsync(string url, UptimeProbeAnalysis probe)
        {
            bool down = !probe.Success || probe.StatusCode < MinStatusCodeOk || probe.StatusCode > MaxStatusCodeOk;
            string severity = down ? "Down" : probe.TtfbMilliseconds >= SlowTtfbMsThreshold ? "Slow" : "Up";

            if (!string.IsNullOrWhiteSpace(_snapshotDirectory))
            {
                var name = Sanitize(url) + "_" + DateTime.UtcNow.ToString("yyyyMMdd_HHmmss") + ".json";
                await TryAsync(() => probe.SaveSnapshotAsync(Path.Combine(_snapshotDirectory!, name), cancellation)).ConfigureAwait(false);
            }

            string reported = _reported.TryGetValue(url, out var last) ? last : "Up";
            if (Notifier is { } notifier && severity != reported)
            {
                string detail = severity == "Slow" ? string.Empty : $" status={probe.StatusCode}";
                // Remembered only after the message was sent, so a failed notification is sent again.
                if (await TryAsync(() => notifier.SendAsync($"Uptime {severity.ToUpperInvariant()}: {url}{detail} ttfb={probe.TtfbMilliseconds}ms", cancellation)).ConfigureAwait(false))
                {
                    _reported[url] = severity;
                }
            }

            var callback = severity switch { "Down" => OnDown, "Slow" => OnSlow, _ => OnUp };
            if (callback != null)
            {
                await TryAsync(() => callback(probe, cancellation)).ConfigureAwait(false);
            }
            if (OnAny is { } onAny)
            {
                await TryAsync(() => onAny(probe, severity, cancellation)).ConfigureAwait(false);
            }
        }

        // One part that fails must not keep the others from running.
        async Task<bool> TryAsync(Func<Task> action)
        {
            cancellation.ThrowIfCancellationRequested();
            try
            {
                await action().ConfigureAwait(false);
                return true;
            }
            catch (Exception error) when (!cancellation.IsCancellationRequested)
            {
                failures.Add(error);
                return false;
            }
        }
    }

    private static string Sanitize(string s)
    {
        foreach (var ch in Path.GetInvalidFileNameChars()) s = s.Replace(ch, '_');
        return s.Replace(":", "_").Replace("/", "_");
    }

    /// <summary>Executes the dispose operation.</summary>
    public void Dispose()
    {
        lock (_lifecycle)
        {
            _disposed = true;
        }
        Stop();
    }
}
