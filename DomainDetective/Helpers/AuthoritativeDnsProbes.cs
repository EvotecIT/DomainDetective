using DnsClientX;
using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Threading;
using System.Threading.Tasks;

namespace DomainDetective.Helpers;

/// <summary>Runs bounded direct DNS probes while retaining missing responses as unavailable evidence.</summary>
internal static class AuthoritativeDnsProbes {
    internal static async Task<TOutput[]> RunAsync<TInput, TOutput>(IEnumerable<TInput> inputs,
        Func<TInput, Task<TOutput>> probe, int concurrency = 8, CancellationToken cancellationToken = default) {
        return await BoundedAsync.RunAsync(inputs as IReadOnlyList<TInput> ?? inputs.ToArray(),
            probe, concurrency, cancellationToken).ConfigureAwait(false);
    }

    internal static Task<DnsResponse?> QueryAsync(string address, string owner, DnsRecordType type,
        int timeoutMs = 2000, CancellationToken cancellationToken = default, bool acceptRefused = false, bool acceptReferral = false, bool requestDnsSec = false) {
        var key = ("authoritative", address, owner.TrimEnd('.').ToLowerInvariant(), type,
            timeoutMs, cancellationToken, acceptRefused, acceptReferral, requestDnsSec);
        Task<DnsResponse?> Query() => QueryCoreAsync(address, owner, type, timeoutMs, cancellationToken, acceptRefused, acceptReferral, requestDnsSec);
        return ScanObservations.Current?.ShareAsync(key, Query) ?? Query();
    }

    private static async Task<DnsResponse?> QueryCoreAsync(string address, string owner, DnsRecordType type,
        int timeoutMs = 2000, CancellationToken cancellationToken = default, bool acceptRefused = false, bool acceptReferral = false, bool requestDnsSec = false) {
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        var admission = ScanObservations.Current?.DirectDnsAdmission;
        bool admitted = false;
        try {
            if (admission != null) { await admission.WaitAsync(cancellationToken).ConfigureAwait(false); admitted = true; }
            cancellationToken.ThrowIfCancellationRequested();
            // Callers supply addresses from authoritative A/AAAA records. Invalid data must
            // remain unavailable rather than starting a new recursive server-name lookup.
            if (!IPAddress.TryParse(address, out _)) { return null; }
            // The caller's whole-analysis deadline bounds queueing. This local
            // budget retains the original time allowed for the actual wire probe.
            deadline.CancelAfter(timeoutMs);
            var query = new DnsMessage(owner, type, new DnsMessageOptions(RequestDnsSec: requestDnsSec, RecursionDesired: false));
            var result = await DnsWireQueryClient.QueryUdpAsync(address, 53, query, timeoutMs,
                useTcpFallback: true, cancellationToken: deadline.Token).ConfigureAwait(false);
            cancellationToken.ThrowIfCancellationRequested();
            var response = result.Response;
            return (acceptReferral ? IsUsableResponse(response)
                : acceptRefused ? IsUsableResponse(response, acceptRefused: true) : IsAuthoritativeResponse(response)) ? response : null;
        } catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested) {
            cancellationToken.ThrowIfCancellationRequested();
            throw;
        }
        catch (Exception ex) when (IsTransportFailure(ex) || ex is ArgumentException || ex is FormatException) {
            cancellationToken.ThrowIfCancellationRequested();
            return null;
        } finally { if (admitted) { admission!.Release(); } }
    }

    /// <summary>Expected network failures; callers retain precedence for their own cancellation token.</summary>
    internal static bool IsTransportFailure(Exception error) => error is TimeoutException || error is OperationCanceledException
        || error is SocketException || error is System.IO.IOException || error is System.Net.Http.HttpRequestException
        || error is DnsClientException;

    internal static bool IsUsableResponse(DnsResponse response, bool acceptRefused = false) =>
        string.IsNullOrEmpty(response.Error) && (response.Status == DnsResponseCode.NoError ||
            response.Status == DnsResponseCode.NXDomain || acceptRefused && response.Status == DnsResponseCode.Refused);

    internal static bool IsAuthoritativeResponse(DnsResponse? response) =>
        response != null && response.IsAuthoritativeAnswer && IsUsableResponse(response);

    /// <summary>Selects the closest enclosing SOA owner from a recursive answer or negative response.</summary>
    internal static string? GetEnclosingSoaZone(string owner, DnsResponse response, bool includeRoot = false) {
        string normalized = owner.Trim().TrimEnd('.');
        return (response.Answers ?? Array.Empty<DnsAnswer>()).Concat(response.Authorities ?? Array.Empty<DnsAnswer>())
            .Where(answer => answer.Type == DnsRecordType.SOA)
            .Select(answer => (answer.Name ?? string.Empty).Trim().TrimEnd('.'))
            .Where(zone => zone.Length > 0 && (normalized.Equals(zone, StringComparison.OrdinalIgnoreCase)
                || normalized.EndsWith("." + zone, StringComparison.OrdinalIgnoreCase)) || includeRoot && zone.Length == 0)
            .OrderByDescending(zone => zone.Length).Select(zone => zone.Length == 0 ? "." : zone).FirstOrDefault();
    }

    /// <summary>
    /// The servers a comparison can expect an answer from. When IPv4 servers replied and no IPv6 server did, the network the
    /// check runs on most likely has no IPv6, so the silent IPv6 addresses are not missing evidence about the zone.
    /// </summary>
    internal static string[] ExpectedServers(IEnumerable<string> attempted, IEnumerable<string> reachable) {
        string[] servers = attempted.ToArray();
        return OnlyIpv4Replies(servers, reachable) ? servers.Where(static server => !IsIpv6(server)).ToArray() : servers;
    }

    private static bool OnlyIpv4Replies(IEnumerable<string> attempted, IEnumerable<string> reachable) {
        string[] replies = reachable.ToArray();
        return attempted.Any(IsIpv6) && !replies.Any(IsIpv6)
            && replies.Any(static value => IPAddress.TryParse(value, out var address) && address.AddressFamily == AddressFamily.InterNetwork);
    }

    private static bool IsIpv6(string value) => IPAddress.TryParse(value, out var address) && address.AddressFamily == AddressFamily.InterNetworkV6;

    internal static void ReportIpv6Reachability(IEnumerable<string> attempted, IEnumerable<string> reachable, InternalLogger logger) {
        if (OnlyIpv4Replies(attempted, reachable)) {
            logger.WriteInformationCode("DNS.Authoritative.IPv6.NoUsableResponse", "No usable authoritative DNS response was observed via IPv6 from this probe; IPv4 responded.");
        }
    }
}
