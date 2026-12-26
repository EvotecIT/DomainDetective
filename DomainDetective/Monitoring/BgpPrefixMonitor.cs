using DnsClientX;
using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;

namespace DomainDetective.Monitoring;

/// <summary>
/// Monitors BGP origin ASNs for domain IP prefixes.
/// </summary>
/// <para>Part of the DomainDetective project.</para>
/// <remarks>
/// Notifications are generated when the ASNs announcing a prefix change or a new
/// prefix appears, helping detect possible hijacks or routing errors. The first
/// complete check is the baseline.
/// </remarks>
public class BgpPrefixMonitor
{
    /// <summary>Domain to monitor.</summary>
    public string Domain { get; set; } = string.Empty;

    /// <summary>Interval between checks.</summary>
    public TimeSpan Interval { get; set; } = TimeSpan.FromMinutes(30);

    /// <summary>Notification sender.</summary>
    public INotificationSender? Notifier { get; set; }

    /// <summary>Configure a webhook notification.</summary>
    public void UseWebhook(string url)
    {
        Notifier = NotificationSenderFactory.CreateWebhook(url);
    }

    /// <summary>Configure an email notification.</summary>
    public void UseEmail(string smtpHost, int port, bool useSsl, string from, string to, string? username = null, string? password = null)
    {
        Notifier = NotificationSenderFactory.CreateEmail(smtpHost, port, useSsl, from, to, username, password);
    }

    /// <summary>Configure a custom notification handler.</summary>
    public void UseCustom(Func<string, CancellationToken, Task> handler)
    {
        Notifier = NotificationSenderFactory.CreateCustom(handler);
    }

    /// <summary>Override prefix query for testing.</summary>
    public Func<CancellationToken, Task<Dictionary<string, int>>>? QueryOverride { private get; set; }

    private readonly BgpPrefixTracker _tracker = new();
    private readonly SemaphoreSlim _runLock = new(1, 1);
    private readonly PeriodicAnalysisLoop _periodic = new();

    /// <summary>Indicates whether monitoring is active.</summary>
    public bool IsRunning => _periodic.IsRunning;

    /// <summary>Failure of the most recent background run, or null when it succeeded.</summary>
    public Exception? LastError => _periodic.LastError;

    /// <summary>Called when a background run fails. The monitor continues with the next run.</summary>
    public Action<Exception>? OnError
    {
        get => _periodic.OnError;
        set => _periodic.OnError = value;
    }

    /// <summary>Starts the monitor. A monitor that is already running starts again.</summary>
    public void Start() => _periodic.Start(Interval, RunAsync);

    /// <summary>Requests cancellation of the running check without waiting for it. A notification handler can call it.</summary>
    public void Stop() => _periodic.RequestStop();

    /// <summary>Cancels the running check and waits for it to end. Call outside notification handlers.</summary>
    public Task StopAsync() => _periodic.StopAsync();

    /// <summary>Runs a single check.</summary>
    public async Task RunAsync(CancellationToken ct = default)
    {
        await _runLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            BgpPrefixLookup current = QueryOverride != null
                ? BgpPrefixLookup.From(await QueryOverride(ct).ConfigureAwait(false))
                : await QueryPrefixesAsync(Domain, ct).ConfigureAwait(false);
            await _tracker.UpdateAsync(Domain, current, (message, token) => Notifier?.SendAsync(message, token) ?? Task.CompletedTask, ct).ConfigureAwait(false);
            PeriodicAnalysisLoop.ThrowIfAny(current.Failures);
        }
        finally
        {
            _runLock.Release();
        }
    }

    /// <summary>Looks up the prefixes of all addresses of a domain. Lookups that fail are listed and do not hide the others.</summary>
    internal static async Task<BgpPrefixLookup> QueryPrefixesAsync(string domain, CancellationToken ct)
    {
        var lookup = new BgpPrefixLookup();
        var config = new DnsConfiguration();
        var addresses = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (DnsRecordType type in new[] { DnsRecordType.A, DnsRecordType.AAAA })
        {
            try
            {
                foreach (DnsAnswer answer in await config.QueryPolicyDNS(domain, type, cancellationToken: ct).ConfigureAwait(false))
                {
                    if (answer.Type == type)
                    {
                        addresses.Add(answer.Data);
                    }
                }
            }
            catch (Exception error) when (!ct.IsCancellationRequested)
            {
                lookup.Failures.Add(error);
            }
        }

        foreach (string address in addresses)
        {
            try
            {
                string json = await SharedHttpClient.GetStringWithRetryAsync($"https://stat.ripe.net/data/prefix-overview/data.json?resource={address}", ct).ConfigureAwait(false);
                using var doc = JsonDocument.Parse(json);
                foreach (var prefix in ParsePrefixes(doc))
                {
                    lookup.Prefixes[prefix.Key] = prefix.Value;
                }
            }
            catch (Exception error) when (!ct.IsCancellationRequested)
            {
                lookup.Failures.Add(error);
            }
        }

        return lookup;
    }

    private static Dictionary<string, int[]> ParsePrefixes(JsonDocument doc)
    {
        var result = new Dictionary<string, int[]>(StringComparer.Ordinal);
        var data = doc.RootElement.GetProperty("data");
        var prefix = data.GetProperty("resource").GetString();
        // Several networks can announce one prefix, and their order in the reply is not fixed.
        int[] origins = data.GetProperty("asns").EnumerateArray().Select(entry => entry.GetProperty("asn").GetInt32()).ToArray();
        if (prefix != null && origins.Length > 0)
        {
            result[prefix] = origins;
        }

        return result;
    }
}
