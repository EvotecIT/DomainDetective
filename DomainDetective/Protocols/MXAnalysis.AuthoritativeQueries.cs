using DnsClientX;
using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;

namespace DomainDetective;

public partial class MXAnalysis {
    private const int RotationRounds = 3;
    private readonly Func<string, string, DnsRecordType, CancellationToken, Task<DnsResponse?>> _queryAuthoritative;

    /// <summary>Creates MX analysis using native authoritative DNS probes.</summary>
    public MXAnalysis() : this((server, owner, type, token) =>
        Helpers.AuthoritativeDnsProbes.QueryAsync(server, owner, type, cancellationToken: token)) { }

    /// <summary>Supplies the direct DNS transport boundary while retaining normal zone discovery.</summary>
    internal MXAnalysis(Func<string, string, DnsRecordType, CancellationToken, Task<DnsResponse?>> queryAuthoritative) {
        _queryAuthoritative = queryAuthoritative ?? throw new ArgumentNullException(nameof(queryAuthoritative));
    }

    private async Task CheckCrossNsConsistencyAsync(string domain, IEnumerable<string> mxHosts, InternalLogger logger,
        AssessmentCollector collector, CancellationToken cancellationToken) {
        if (DnsConfiguration.QueryDnsOverride != null) {
            logger.WriteVerbose("Skipping MX cross-NS consistency checks because DNS queries are running through an override.");
            return;
        }
        var targets = mxHosts.Select(NormalizeHost).Distinct(StringComparer.OrdinalIgnoreCase).ToArray();
        var authorities = await DiscoverComparisonAuthoritiesAsync(domain, targets, cancellationToken).ConfigureAwait(false);
        var discovery = authorities[NormalizeHost(domain)];
        var requests = new List<(string Owner, string Server, DnsRecordType Type)>();
        requests.AddRange(discovery.Addresses.Select(server => (domain, server, DnsRecordType.MX)));
        foreach (string host in targets) {
            foreach (string server in authorities[host].Addresses) {
                requests.Add((host, server, DnsRecordType.A));
                requests.Add((host, server, DnsRecordType.AAAA));
            }
        }

        // One admission slot owns one question, including its transport fallback.
        // Slow endpoints cannot multiply the concurrency limit through nested batches.
        int concurrency = Math.Max(1, Math.Min(AuthoritativeMaxParallelism,
            DnsConfiguration.ResolverMaxConcurrency ?? int.MaxValue));
        var responses = await Helpers.AuthoritativeDnsProbes.RunAsync(requests, async request => {
            var response = await _queryAuthoritative(request.Server, request.Owner, request.Type, cancellationToken).ConfigureAwait(false);
            return (request.Owner, request.Server, request.Type, Response: response);
        }, concurrency, cancellationToken).ConfigureAwait(false);

        var mxByServer = new Dictionary<string, HashSet<string>>(StringComparer.OrdinalIgnoreCase);
        foreach (var item in responses) {
            if (!Helpers.AuthoritativeDnsProbes.IsAuthoritativeResponse(item.Response)) { continue; }
            var key = TtlAnswerKey(item.Owner, item.Type);
            if (!_authoritativeTtlAnswers.ContainsKey(key)) {
                _authoritativeTtlAnswers[key] = (item.Response!.Answers ?? Array.Empty<DnsAnswer>()).Where(answer => answer.Type == item.Type).ToArray();
            }
        }
        foreach (var item in responses.Where(item => item.Type == DnsRecordType.MX)) {
            if (!Helpers.AuthoritativeDnsProbes.IsAuthoritativeResponse(item.Response)) { continue; }
            mxByServer[item.Server] = new HashSet<string>((item.Response!.Answers ?? Array.Empty<DnsAnswer>())
                .Select(answer => FormatMx(answer.Data)), StringComparer.OrdinalIgnoreCase);
        }
        // Any reply over IPv6 shows that this network has it, also when another server or question got no answer.
        var answered = responses.Where(item => Helpers.AuthoritativeDnsProbes.IsAuthoritativeResponse(item.Response)).Select(item => item.Server).ToArray();
        Helpers.AuthoritativeDnsProbes.ReportIpv6Reachability(discovery.Addresses, answered, logger);
        RecordRrsetCompleteness(Helpers.AuthoritativeDnsProbes.ExpectedServers(discovery.Addresses, answered).Length, mxByServer.Count, domain, logger, collector, discovery.Incomplete);
        RecordRrsetConsistency(domain, mxByServer.Values, logger, collector);
        var resolved = new HashSet<string>(MxRecords.Select(FormatMx), StringComparer.OrdinalIgnoreCase);
        MxRrsetMatchesNameServers = mxByServer.Count == 0 ? null : mxByServer.Values.All(resolved.SetEquals);

        var byOwner = responses.Where(item => item.Type != DnsRecordType.MX).ToLookup(item => item.Owner, StringComparer.OrdinalIgnoreCase);
        TargetAddressComparisonIncomplete = false;
        string ownDomain = CertificateTransparencyNameUtility.GetRegistrableDomainOrSelf(NormalizeHost(domain));
        foreach (string host in targets) {
            var expected = new HashSet<string>(Helpers.AuthoritativeDnsProbes.ExpectedServers(authorities[host].Addresses, answered), StringComparer.OrdinalIgnoreCase);
            var families = byOwner[host].Where(item => expected.Contains(item.Server)).GroupBy(item => item.Server, StringComparer.OrdinalIgnoreCase).Select(server => (
                A: server.First(item => item.Type == DnsRecordType.A).Response,
                Aaaa: server.First(item => item.Type == DnsRecordType.AAAA).Response)).ToArray();
            bool managedElsewhere = !host.Equals(ownDomain, StringComparison.OrdinalIgnoreCase) && !host.EndsWith("." + ownDomain, StringComparison.OrdinalIgnoreCase);
            Task<bool> RotatesAsync(DnsRecordType type, IEnumerable<DnsResponse?> answers) => managedElsewhere || SameAddresses(answers, type)
                ? Task.FromResult(false)
                : RotatesAddressesAsync(host, type, byOwner[host].Where(item => item.Type == type).Select(item => (item.Server, item.Response)).ToArray(), concurrency, cancellationToken);
            bool rotatesA = await RotatesAsync(DnsRecordType.A, families.Select(row => row.A)).ConfigureAwait(false);
            bool rotatesAaaa = await RotatesAsync(DnsRecordType.AAAA, families.Select(row => row.Aaaa)).ConfigureAwait(false);
            RecordTargetAddressEvidence(host, families, logger, collector, authorities[host].Incomplete, managedElsewhere, rotatesA, rotatesAaaa);
        }
    }

    /// <summary>Asks the same servers again. A server that contradicts itself rotates its answers, so a difference between servers proves nothing.</summary>
    private async Task<bool> RotatesAddressesAsync(string host, DnsRecordType type, IReadOnlyList<(string Server, DnsResponse? Response)> earlier,
        int concurrency, CancellationToken cancellationToken) {
        for (int round = 0; round < RotationRounds; round++) {
            using var observations = Helpers.ScanObservations.AskAgain();
            bool[] changed = (await Helpers.AuthoritativeDnsProbes.RunAsync(earlier, async item => {
                var again = await _queryAuthoritative(item.Server, host, type, cancellationToken).ConfigureAwait(false);
                return !SameAddresses(new[] { item.Response, again }, type);
            }, concurrency, cancellationToken).ConfigureAwait(false)).ToArray();
            if (changed.Any(static value => value)) { return true; }
        }
        return false;
    }
}
