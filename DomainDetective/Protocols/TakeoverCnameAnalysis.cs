using DnsClientX;
using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using DomainDetective.Helpers;

namespace DomainDetective;

/// <summary>
/// Detects CNAME records pointing to cloud providers prone to subdomain takeover.
/// </summary>
/// <para>Part of the DomainDetective project.</para>
public partial class TakeoverCnameAnalysis : IHasAssessments
{
    /// <summary>DNS configuration for lookups.</summary>
    public DnsConfiguration DnsConfiguration { get; set; } = new();
    /// <summary>Override DNS query logic.</summary>
    public Func<string, DnsRecordType, Task<DnsAnswer[]>>? QueryDnsOverride { private get; set; }

    /// <summary>Domain that was checked.</summary>
    public string? Subject { get; private set; }
    /// <summary>Indicates whether a CNAME record exists.</summary>
    public bool CnameRecordExists { get; private set; }
    /// <summary>CNAME target if found.</summary>
    public string? Target { get; private set; }
    /// <summary>True when the CNAME points to a known takeover risk provider.</summary>
    public bool IsTakeoverRisk { get; private set; }

    private static HashSet<string> _providerDomains = LoadDefaultProviders();

    private static HashSet<string> LoadDefaultProviders() {
        try {
            using var stream = typeof(TakeoverCnameAnalysis).Assembly.GetManifestResourceStream("DomainDetective.takeover.json");
            if (stream != null) {
                using var reader = new StreamReader(stream);
                    var json = reader.ReadToEnd();
                    var entries = JsonSerializer.Deserialize<string[]>(json)
                        ?.Where(s => !string.IsNullOrWhiteSpace(s))
                        ?? Enumerable.Empty<string>();
                    return new HashSet<string>(entries, StringComparer.OrdinalIgnoreCase);
            }
        } catch {
            // ignore malformed resource
        }
        return new HashSet<string>(Array.Empty<string>(), StringComparer.OrdinalIgnoreCase);
    }

    /// <summary>Loads takeover provider list from a JSON file.</summary>
    /// <param name="filePath">JSON array file path.</param>
    public static void LoadTakeoverList(string filePath) {
        if (!File.Exists(filePath)) {
            return;
        }
        try {
            using var stream = File.OpenRead(filePath);
            var entries = JsonSerializer.DeserializeAsync<string[]>(stream)
                .GetAwaiter().GetResult()
                ?.Where(s => !string.IsNullOrWhiteSpace(s))
                ?? Enumerable.Empty<string>();
            _providerDomains = new HashSet<string>(entries, StringComparer.OrdinalIgnoreCase);
        } catch {
            // ignore malformed list
        }
    }

    /// <summary>Returns the most specific suffix from the active provider list that contains <paramref name="target"/>.</summary>
    internal static string? MatchProviderSuffix(string target) => MatchSuffix(target, _providerDomains);

    /// <summary>Returns the most specific suffix from <paramref name="suffixes"/> that contains <paramref name="target"/>.</summary>
    internal static string? MatchSuffix(string target, IEnumerable<string> suffixes) {
        string? match = null;
        foreach (string suffix in suffixes) {
            string normalized = (suffix ?? string.Empty).Trim().Trim('.');
            if (normalized.Length == 0 || !DomainHelper.IsDomainOrSubdomainOf(target, normalized)) {
                continue;
            }
            if (match == null || normalized.Length > match.Length) {
                match = normalized.ToLowerInvariant();
            }
        }
        return match;
    }

    private async Task<DnsAnswer[]> QueryDns(string name, DnsRecordType type, CancellationToken cancellationToken)
    {
        if (QueryDnsOverride != null)
        {
            return await QueryDnsOverride(name, type).WaitWithCancellation(cancellationToken);
        }

        return await DnsConfiguration.QueryPolicyDNS(name, type, cancellationToken: cancellationToken);
    }

    /// <summary>
    /// Queries the domain CNAME and determines if it belongs to a risky provider.
    /// </summary>
    public async Task Analyze(string domainName, InternalLogger logger, CancellationToken ct = default)
    {
        AssessmentCollector.StartRun(this, ct);
        using var _collector = AssessmentCollector.ForAnalysis(logger, this, category: "TAKEOVER", target: domainName);
        Subject = domainName;
        Status = TakeoverStatus.NotChecked;
        Evidence = null;
        CnameRecordExists = false;
        Target = null;
        IsTakeoverRisk = false;
        ct.ThrowIfCancellationRequested();

        var cname = await QueryDns(domainName, DnsRecordType.CNAME, ct);
        if (cname == null || cname.Length == 0)
        {
            logger?.WriteVerbose("No CNAME record found.");
            return;
        }

        Target = cname[0].Data.TrimEnd('.');
        CnameRecordExists = true;
        logger?.WriteVerbose("CNAME target {0}", Target);

        IsTakeoverRisk = Target != null && _providerDomains.Any(d => DomainHelper.IsDomainOrSubdomainOf(Target, d));
        if (IsTakeoverRisk)
        {
            await ConfirmAsync(domainName, ct).ConfigureAwait(false);
            switch (Status)
            {
                case TakeoverStatus.Unclaimed:
                    logger?.WriteErrorCode(TakeoverCnameCodes.Unclaimed, "Others may be able to take over {0}: {1}", domainName, Evidence);
                    break;
                case TakeoverStatus.InUse:
                    logger?.WriteInformationCode(TakeoverCnameCodes.InUse, "CNAME target {0} is in use", Target);
                    break;
                default:
                    logger?.WriteWarningCode(TakeoverCnameCodes.RiskyProvider, "CNAME target {0} is hosted on a takeover prone provider", Target);
                    break;
            }
        }
    }

    /// <summary>Gets the assessments value.</summary>
    public List<Assessment> Assessments { get; } = new();
    /// <summary>Represents the recommendations value.</summary>
    public IReadOnlyList<RecommendationAdvice> Recommendations => RecommendationEngine.From(Assessments);
}
