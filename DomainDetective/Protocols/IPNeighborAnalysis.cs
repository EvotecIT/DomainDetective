using DnsClientX;
using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;

namespace DomainDetective;

/// <summary>
/// Collects domains resolving to the same IP address using PTR and passive DNS.
/// </summary>
/// <para>Part of the DomainDetective project.</para>
public class IPNeighborAnalysis : IHasAssessments
{
    /// <summary>Subject of the check (domain name).</summary>
    public string? Subject { get; set; }
    /// <summary>DNS configuration used for lookups.</summary>
    public DnsConfiguration DnsConfiguration { get; set; } = new();
    /// <summary>Override for DNS queries during testing.</summary>
    public Func<string, DnsRecordType, Task<DnsAnswer[]>>? QueryDnsOverride { private get; set; }
    /// <summary>Override for passive DNS lookups.</summary>
    public Func<string, Task<List<string>>>? PassiveDnsLookupOverride { private get; set; }

    /// <summary>Results keyed by IP address.</summary>
    public List<IPNeighborResult> Results { get; private set; } = new();
    /// <summary>Errors encountered during analysis.</summary>
    public List<Exception> Errors { get; private set; } = new();
    /// <summary>Override for RPKI validity checks.</summary>
    public Func<string, Task<bool>>? RPKIValidationOverride { private get; set; }

    internal HttpClient HttpClient { get; set; } = SharedHttpClient.Instance;

    /// <summary>Gets the assessments value.</summary>
    public List<Assessment> Assessments { get; } = new();
    /// <summary>TTL for passive DNS cache entries.</summary>
    public TimeSpan PassiveDnsCacheTtl { get; set; } = TimeSpan.FromMinutes(30);
    private readonly System.Collections.Concurrent.ConcurrentDictionary<string, (DateTime ts, List<string> list)> _passiveDnsCache = new();

    private static string Categorize(int count)
    {
        if (count >= 200) return "Extreme";
        if (count >= 50) return "High";
        if (count >= 10) return "Medium";
        return "Low";
    }

    private async Task<DnsAnswer[]> QueryDns(string name, DnsRecordType type)
    {
        if (QueryDnsOverride != null)
        {
            return await QueryDnsOverride(name, type);
        }
        return await DnsConfiguration.QueryDNS(name, type);
    }

    private async Task<List<string>> QueryPassiveDns(string ip, InternalLogger logger, CancellationToken ct)
    {
        if (PassiveDnsLookupOverride != null)
        {
            return await PassiveDnsLookupOverride(ip);
        }

        if (_passiveDnsCache.TryGetValue(ip, out var cached) && DateTime.UtcNow - cached.ts < PassiveDnsCacheTtl)
        {
            return cached.list;
        }

        try
        {
            var client = SharedHttpClient.Instance;
            var url = $"https://api.hackertarget.com/reverseiplookup/?q={ip}";
            using var resp = await client.GetAsync(url, ct);
            if (!resp.IsSuccessStatusCode)
            {
                return new List<string>();
            }
            var text = await resp.Content.ReadAsStringAsync();
        var domains = text.Split(new[] { '\n' }, StringSplitOptions.RemoveEmptyEntries)
                .Select(d => d.Trim())
                .Where(d => d.Length > 0 && !d.StartsWith("error", StringComparison.OrdinalIgnoreCase))
                .ToList();
            _passiveDnsCache[ip] = (DateTime.UtcNow, domains);
            return domains;
        }
        catch (Exception ex) when (!ct.IsCancellationRequested)
        {
            logger?.WriteErrorCode(IpNeighborCodes.PassiveDnsQueryFailed, "Passive DNS query failed for {0}: {1}", ip, ex.Message);
            return new List<string>();
        }
    }

    private async Task<RpkiValidationState> QueryRpki(string ip, InternalLogger logger, CancellationToken ct) {
        if (RPKIValidationOverride != null) {
            return await RPKIValidationOverride(ip) ? RpkiValidationState.Valid : RpkiValidationState.Invalid;
        }

        try {
            var (prefix, asn) = await Helpers.IpNetworkMetadata.PrefixAsync(HttpClient, ip, ct).ConfigureAwait(false);
            string? status = await Helpers.IpNetworkMetadata.RpkiStatusAsync(HttpClient, prefix, asn, ct).ConfigureAwait(false);
            return Helpers.IpNetworkMetadata.ParseRpkiStatus(status);
        } catch (Exception ex) when (!ct.IsCancellationRequested) {
            // Downgrade external dependency failures to warnings to avoid terminating error records in PowerShell.
            logger?.WriteWarningCode(RpkiCodes.QueryFailed, "RPKI query failed for {0}: {1}", ip, ex.Message);
            return RpkiValidationState.QueryFailed;
        }
    }

    /// <summary>
    /// Queries PTR and passive DNS for all IPs of <paramref name="domainName"/>.
    /// </summary>
    public async Task Analyze(string domainName, InternalLogger logger, CancellationToken ct = default)
    {
        Subject = domainName;
        AssessmentCollector.StartRun(this, ct);
        Results = new List<IPNeighborResult>();
        Errors = new List<Exception>();
        var answers = await QueryDns(domainName, DnsRecordType.A);
        var aaaa = await QueryDns(domainName, DnsRecordType.AAAA);

        var tasks = answers.Concat(aaaa).Select(async record =>
        {
            ct.ThrowIfCancellationRequested();
            if (!IPAddress.TryParse(record.Data, out var ip))
            {
                return;
            }

            var ipStr = ip.ToString();
            var ptrName = ip.ToPtrFormat() + (ip.AddressFamily == System.Net.Sockets.AddressFamily.InterNetworkV6 ? ".ip6.arpa" : ".in-addr.arpa");
            var list = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

            try
            {
                var ptr = await QueryDns(ptrName, DnsRecordType.PTR);
                if (ptr.Length > 0)
                {
                    list.Add(ptr[0].Data.TrimEnd('.'));
                }

                foreach (var dom in await QueryPassiveDns(ipStr, logger, ct))
                {
                    list.Add(dom);
                }

                var rpkiState = await QueryRpki(ipStr, logger, ct);

                lock (Results)
                {
                    Results.Add(new IPNeighborResult {
                        IpAddress = ipStr,
                        Domains = list.ToList(),
                        RpkiState = rpkiState,
                        CoHostCount = list.Count,
                        Category = Categorize(list.Count),
                        Type = "Apex"
                    });
                }
                // Emit assessment if excessive number of co-hosted domains
                if (list.Count > 50)
                {
                    using var _collector = logger != null ? AssessmentCollector.ForAnalysis(logger, this, category: "IPNeighbor", target: ipStr) : null;
                    logger?.WriteWarningCode(IpNeighborCodes.ExcessiveCoHosts, "{0} co-hosted domains observed on {1}", list.Count, ipStr);
                }
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested)
            {
                throw;
            }
            catch (Exception ex)
            {
                lock (Errors)
                {
                    Errors.Add(ex);
                }
                logger?.WriteErrorCode(IpNeighborCodes.AnalysisFailed, "Neighbor analysis failed for {0}: {1}", ipStr, ex.Message);
            }
        });

        await Task.WhenAll(tasks);

        if (!Results.Any(r => r.CoHostCount > 50))
        {
            using var _collector = logger != null ? AssessmentCollector.ForAnalysis(logger, this, category: "IPNeighbor", target: domainName) : null;
            logger?.WriteInformationCode(IpNeighborCodes.NoMaliciousNeighbors, "No malicious IP neighbors detected");
        }
    }

    /// <summary>
    /// Enumerates neighbors for IPs used by MX targets of the domain.
    /// </summary>
    public async Task AnalyzeMx(string domainName, InternalLogger logger, CancellationToken ct = default)
    {
        Subject = domainName;
        // Mail hosts add to the addresses that Analyze collected, so only an earlier mail host pass is replaced.
        ct.ThrowIfCancellationRequested();
        Results.RemoveAll(result => result.Type == "MX");
        lock (Assessments) { Assessments.RemoveAll(item => item.Source == "MX"); }
        var mxRecords = await QueryDns(domainName, DnsRecordType.MX);
        var mxHosts = CertificateAnalysis.ExtractMxHosts(mxRecords);
        foreach (var host in mxHosts)
        {
            ct.ThrowIfCancellationRequested();
            var a = await QueryDns(host, DnsRecordType.A);
            var aaaa = await QueryDns(host, DnsRecordType.AAAA);
            foreach (var record in a.Concat(aaaa))
            {
                if (!IPAddress.TryParse(record.Data, out var ip)) continue;
                var ipStr = ip.ToString();
                var list = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                try
                {
                    foreach (var dom in await QueryPassiveDns(ipStr, logger, ct)) list.Add(dom);
                    var rpkiState = await QueryRpki(ipStr, logger, ct);
                    lock (Results)
                    {
                        Results.Add(new IPNeighborResult {
                            IpAddress = ipStr,
                            Domains = list.ToList(),
                            RpkiState = rpkiState,
                            CoHostCount = list.Count,
                            Category = Categorize(list.Count),
                            Type = "MX"
                        });
                    }
                    if (list.Count > 50)
                    {
                        using var _collector = AssessmentCollector.ForAnalysis(logger, this, category: "IPNeighbor", target: ipStr, source: "MX");
                        logger.WriteWarningCode(IpNeighborCodes.MailOnSharedIp, "MX IP {0} hosts {1} domains", ipStr, list.Count);
                    }
                }
                catch (OperationCanceledException) when (ct.IsCancellationRequested)
                {
                    throw;
                }
                catch (Exception ex)
                {
                    lock (Errors) { Errors.Add(ex); }
                    logger.WriteErrorCode(IpNeighborCodes.AnalysisFailed, "Neighbor analysis failed for MX IP {0}: {1}", ipStr, ex.Message);
                }
            }
        }

        if (!Results.Any(r => r.CoHostCount > 50))
        {
            using var _collector = AssessmentCollector.ForAnalysis(logger, this, category: "IPNeighbor", target: domainName, source: "MX");
            logger.WriteInformationCode(IpNeighborCodes.NoMaliciousNeighbors, "No malicious IP neighbors detected");
        }
    }

    /// <summary>Represents the recommendations value.</summary>
    public IReadOnlyList<RecommendationAdvice> Recommendations => RecommendationEngine.From(Assessments);
}
