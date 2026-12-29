using DnsClientX;
using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Threading;
using System.Threading.Tasks;

namespace DomainDetective;

public partial class MXAnalysis {
    private static DnsAnswer[] FilterRecursiveAnswers(DnsAnswer[]? answers, DnsRecordType type) {
        var selected = (answers ?? Array.Empty<DnsAnswer>()).Where(answer => answer.Type == type).ToArray();
        if (type == DnsRecordType.A || type == DnsRecordType.AAAA) {
            var family = type == DnsRecordType.A ? System.Net.Sockets.AddressFamily.InterNetwork : System.Net.Sockets.AddressFamily.InterNetworkV6;
            if (selected.Any(answer => !IPAddress.TryParse(answer.Data, out var ip) || ip.AddressFamily != family)) {
                throw new FormatException($"DNS {type} lookup returned an invalid address.");
            }
        }
        return selected;
    }

    private async Task<(DnsAnswer[]? Answers, bool NxDomain)> QueryRecursiveEvidenceAsync(string owner, DnsRecordType type, CancellationToken cancellationToken = default) {
        try {
            var response = await QueryRecursiveResponseAsync(owner, type, cancellationToken);
            if (response == null) { return (null, false); }
            return (FilterRecursiveAnswers(response.Answers, type), response.Status == DnsResponseCode.NXDomain);
        } catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested) { throw; }
        catch (Exception ex) when (ex is OperationCanceledException || ex is TimeoutException ||
            ex is System.Net.Sockets.SocketException || ex is InvalidOperationException || ex is FormatException || ex is ArgumentException || ex is DnsClientException) { return (null, false); }
    }

    /// <summary>
    /// Reads whether a host is an alias from its address answer: a name that holds a CNAME cannot hold an address itself.
    /// An answer without a record at the host proves neither, so the alias status stays unknown.
    /// </summary>
    private async Task<(DnsAnswer[] Cnames, bool Succeeded)> ReadAliasFromAddressAsync(string host, CancellationToken cancellationToken) {
        foreach (var type in new[] { DnsRecordType.A, DnsRecordType.AAAA }) {
            var response = await QueryRecursiveResponseAsync(host, type, cancellationToken);
            var own = (response?.Answers ?? Array.Empty<DnsAnswer>())
                .Where(answer => string.Equals(NormalizeHost(answer.Name), NormalizeHost(host), StringComparison.Ordinal)).ToArray();
            var cnames = own.Where(static answer => answer.Type == DnsRecordType.CNAME).ToArray();
            if (cnames.Length > 0) { return (cnames, true); }
            if (own.Any(answer => answer.Type == type)) { return (Array.Empty<DnsAnswer>(), true); }
        }
        return (Array.Empty<DnsAnswer>(), false);
    }

    internal async Task<(List<string> Addresses, bool Incomplete)> DiscoverAuthoritativeServersAsync(string domain, CancellationToken cancellationToken = default) {
        var ns = await QueryRecursiveEvidenceAsync(domain, DnsRecordType.NS, cancellationToken);
        var hosts = (ns.Answers ?? Array.Empty<DnsAnswer>()).Where(answer => answer.Type == DnsRecordType.NS)
            .Select(answer => NormalizeHost(answer.Data)).Where(host => host.Length > 0).Distinct(StringComparer.OrdinalIgnoreCase).ToArray();
        bool incomplete = ns.Answers == null || hosts.Length == 0;
        var addresses = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var requests = hosts.SelectMany(host => new[] { (Host: host, Type: DnsRecordType.A), (Host: host, Type: DnsRecordType.AAAA) }).ToArray();
        var responses = await Helpers.AuthoritativeDnsProbes.RunAsync(requests,
            request => QueryRecursiveEvidenceAsync(request.Host, request.Type, cancellationToken),
            Math.Max(1, Math.Min(16, DnsConfiguration.ResolverMaxConcurrency ?? 16)), cancellationToken).ConfigureAwait(false);
        for (int index = 0; index < hosts.Length; index++) {
            var a = responses[index * 2];
            var aaaa = responses[index * 2 + 1];
            incomplete |= a.Answers == null || aaaa.Answers == null;
            bool resolved = false;
            foreach (var answer in (a.Answers ?? Array.Empty<DnsAnswer>()).Concat(aaaa.Answers ?? Array.Empty<DnsAnswer>())) {
                if (IPAddress.TryParse(answer.Data, out var ip)) { addresses.Add(ip.ToString()); resolved = true; }
                else { incomplete = true; }
            }
            incomplete |= !resolved;
        }
        return (addresses.ToList(), incomplete);
    }

    internal void RecordRrsetCompleteness(int intendedServers, int respondingServers, string domain, InternalLogger logger, AssessmentCollector? collector = null, bool discoveryIncomplete = false) {
        MxRrsetComparisonIncomplete = discoveryIncomplete || intendedServers == 0 || respondingServers < intendedServers;
        if (MxRrsetComparisonIncomplete) {
            using var ownedCollector = collector == null ? AssessmentCollector.ForAnalysis(logger, this, category: "MX") : null;
            using ((collector ?? ownedCollector!).PushTarget(domain)) {
                logger.WriteInformationCode("MX.Rrset.ComparisonIncomplete", "Authoritative MX RRset comparison was incomplete.");
            }
        }
    }

    internal void RecordRrsetConsistency(string domain, IEnumerable<HashSet<string>> rrsets, InternalLogger logger, AssessmentCollector? collector = null) {
        var sets = rrsets.ToArray();
        if (sets.Length < 2 || sets.Skip(1).All(set => sets[0].SetEquals(set))) { return; }
        MxRrsetConsistentAcrossNs = false;
        using var ownedCollector = collector == null ? AssessmentCollector.ForAnalysis(logger, this, category: "MX") : null;
        using var scope = (collector ?? ownedCollector!).PushTarget(domain);
        logger.WriteWarningCode(MxCodes.RrsetInconsistentAcrossNs, "MX RRset differs across name servers");
    }

    /// <summary>Whether every conclusive response holds the same addresses.</summary>
    private static bool SameAddresses(IEnumerable<DnsResponse?> responses, DnsRecordType type) {
        HashSet<string>? first = null;
        foreach (var response in responses) {
            if (!Helpers.AuthoritativeDnsProbes.IsAuthoritativeResponse(response)) { continue; }
            var answers = new HashSet<string>((response!.Answers ?? Array.Empty<DnsAnswer>())
                .Where(answer => answer.Type == type).Select(answer => answer.Data), StringComparer.OrdinalIgnoreCase);
            if (first == null) { first = answers; }
            else if (!first.SetEquals(answers)) { return false; }
        }
        return true;
    }

    internal void RecordTargetAddressEvidence(string host, IEnumerable<(DnsResponse? A, DnsResponse? Aaaa)> responses, InternalLogger logger, AssessmentCollector? collector = null, bool discoveryIncomplete = false, bool managedElsewhere = false, bool rotatesA = false, bool rotatesAaaa = false) {
        var rows = responses.Select(row => (
            A: Helpers.AuthoritativeDnsProbes.IsAuthoritativeResponse(row.A) ? row.A : null,
            Aaaa: Helpers.AuthoritativeDnsProbes.IsAuthoritativeResponse(row.Aaaa) ? row.Aaaa : null)).ToArray();
        bool incomplete = discoveryIncomplete || rows.Length == 0 || rows.Any(row => row.A == null || row.Aaaa == null);
        TargetAddressComparisonIncomplete |= incomplete;
        bool differsA = !SameAddresses(rows.Select(row => row.A), DnsRecordType.A);
        bool differsAaaa = !SameAddresses(rows.Select(row => row.Aaaa), DnsRecordType.AAAA);
        bool contradicts = !managedElsewhere && (differsA && !rotatesA || differsAaaa && !rotatesAaaa);
        using var ownedCollector = collector == null ? AssessmentCollector.ForAnalysis(logger, this, category: "MX") : null;
        using var scope = (collector ?? ownedCollector!).PushTarget(host);
        if ((differsA || differsAaaa) && !contradicts) {
            // Load balancing answers with another subset each time, so the servers do not disagree about the zone.
            logger.WriteInformationCode("MX.TargetAddress.Varies", managedElsewhere
                ? "The operator of {0} answers with varying addresses, which is normal for a hosted mail service."
                : "The name servers of {0} rotate its addresses between queries.", host);
        } else if (contradicts) {
            TargetAddressConsistentAcrossNs = false;
            logger.WriteWarningCode(MxCodes.TargetAddressInconsistentAcrossNs, "A/AAAA differs across name servers");
        }
        if (incomplete) {
            logger.WriteInformationCode("MX.TargetAddress.ComparisonIncomplete", "Authoritative MX address comparison was incomplete for {0}.", host);
        }
    }
}
