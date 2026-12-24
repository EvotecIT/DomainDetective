using DnsClientX;
using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using DomainDetective.Helpers;

namespace DomainDetective;

/// <summary>
/// Resolves CNAME targets and detects dangling references.
/// </summary>
/// <para>Part of the DomainDetective project.</para>
/// <remarks>
/// A dangling CNAME occurs when the target no longer resolves. Such records may
/// expose domains to subdomain takeovers.
/// </remarks>
public class DanglingCnameAnalysis : IHasAssessments {
    /// <summary>Domain under analysis.</summary>
    public string? Subject { get; set; }
    /// <summary>Gets or sets DNS configuration for queries.</summary>
    public DnsConfiguration DnsConfiguration { get; set; } = new DnsConfiguration();
    /// <summary>Gets or sets override for DNS queries.</summary>
    public Func<string, DnsRecordType, Task<DnsAnswer[]>>? QueryDnsOverride { private get; set; }
    /// <summary>Gets a value indicating whether a CNAME exists for the domain.</summary>
    public bool CnameRecordExists { get; private set; }
    /// <summary>Gets the CNAME target if one was found.</summary>
    public string? Target { get; private set; }
    /// <summary>Gets a value indicating whether the target resolves.</summary>
    public bool TargetResolves { get; private set; }
    /// <summary>Gets a value indicating whether the target belongs to a known service.</summary>
    public bool KnownService { get; private set; }
    /// <summary>If DNS lookups fail, explains why.</summary>
    public string? FailureReason { get; private set; }
    /// <summary>Gets whether completed DNS lookups establish that the CNAME target does not resolve.</summary>
    public bool IsDangling => CnameRecordExists && FailureReason == null && !TargetResolves;
    /// <summary>Gets a value indicating whether the target is an unclaimed service.</summary>
    public bool UnclaimedService => IsDangling && KnownService;

    private static readonly string[] _serviceDomains = new[] {
        "azurewebsites.net",
        "github.io",
        "herokudns.com",
        "cloudfront.net"
    };

    private async Task<DnsAnswer[]> QueryDns(string name, DnsRecordType type, CancellationToken cancellationToken) {
        if (QueryDnsOverride != null) {
            return await QueryDnsOverride(name, type).WaitWithCancellation(cancellationToken);
        }
        return await DnsConfiguration.QueryPolicyDNS(name, type, cancellationToken: cancellationToken);
    }

    /// <summary>
    /// Queries the CNAME record for a domain and checks the target.
    /// </summary>
    public async Task Analyze(string domainName, InternalLogger logger, CancellationToken ct = default) {
        AssessmentCollector.StartRun(this, ct);
        using var _collector = AssessmentCollector.ForAnalysis(logger, this, category: "CNAME", target: domainName);
        Subject = domainName;
        CnameRecordExists = false;
        Target = null;
        TargetResolves = false;
        KnownService = false;
        FailureReason = null;
        ct.ThrowIfCancellationRequested();
        DnsAnswer[] cname;
        try {
            cname = await QueryDns(domainName, DnsRecordType.CNAME, ct);
        } catch (OperationCanceledException) { throw; }
        catch (Exception ex) {
            FailureReason = $"DNS lookup failed: {ex.Message}";
            logger?.WriteErrorCode(DanglingCnameCodes.DnsLookupFailed, "DNS lookup failed for {0}: {1}", domainName, ex.Message);
            return;
        }
        if (cname == null || cname.Length == 0) {
            logger?.WriteVerbose("No CNAME record found.");
            return;
        }

        Target = cname[0].Data.TrimEnd('.');
        CnameRecordExists = true;
        logger?.WriteVerbose("CNAME target {0}", Target);

        KnownService = Target != null && _serviceDomains.Any(s => DomainHelper.IsDomainOrSubdomainOf(Target, s));
        DnsAnswer[] a;
        DnsAnswer[] aaaa;
        try {
            a = await QueryDns(Target!, DnsRecordType.A, ct);
            aaaa = await QueryDns(Target!, DnsRecordType.AAAA, ct);
        } catch (OperationCanceledException) { throw; }
        catch (Exception ex) {
            FailureReason = $"DNS lookup failed: {ex.Message}";
            logger?.WriteErrorCode(DanglingCnameCodes.DnsLookupFailed, "DNS lookup failed for {0}: {1}", Target, ex.Message);
            return;
        }
        TargetResolves = (a != null && a.Any()) || (aaaa != null && aaaa.Any());

        if (!TargetResolves) {
            logger?.WriteWarningCode(DanglingCnameCodes.TargetDoesNotResolve, "CNAME target {0} does not resolve", Target);
        }
    }

    /// <summary>Gets the assessments value.</summary>
    public List<Assessment> Assessments { get; } = new();
    /// <summary>Represents the recommendations value.</summary>
    public IReadOnlyList<RecommendationAdvice> Recommendations => RecommendationEngine.From(Assessments);
}
