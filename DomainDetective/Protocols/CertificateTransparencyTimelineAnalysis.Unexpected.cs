using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using DnsClientX;

namespace DomainDetective;

public sealed partial class CertificateTransparencyTimelineAnalysis
{
    // Certificates issued this recently are unlikely to be older than the CAA policy.
    private const int RecentIssuanceDays = 30;
    private const int MaxPolicyLookups = 200;
    private const int MaxFailedLookups = 3;

    /// <summary>
    /// Issuers this domain is supposed to use, by authority ("DigiCert"), organization or CAA name ("digicert.com"). When
    /// set, every valid certificate from another issuer is listed in <see cref="UnexpectedCertificates"/> and CAA is not compared.
    /// </summary>
    public List<string> ExpectedIssuers { get; } = new();

    /// <summary>
    /// Valid certificates from issuers that the CAA policy or <see cref="ExpectedIssuers"/> does not include, newest first.
    /// Issuers whose CAA names are not known are left out.
    /// </summary>
    public IReadOnlyList<UnexpectedCertificate> UnexpectedCertificates { get; private set; } = Array.Empty<UnexpectedCertificate>();

    /// <summary>Why the certificates could not all be compared with the CAA policy; null when they were, or when no lookup was available.</summary>
    public string? CaaComparisonFailureReason { get; private set; }

    /// <summary>Looks up the CAA records of exactly one name. Set by <see cref="DomainHealthCheck"/>; without it CAA is not compared.</summary>
    internal Func<string, CancellationToken, Task<DnsAnswer[]>>? CaaLookup { get; set; }

    private async Task FindUnexpectedCertificatesAsync(IEnumerable<CtCertificateAggregate> certificates, DateTimeOffset now, CancellationToken cancellationToken)
    {
        var found = new List<UnexpectedCertificate>();
        var policies = new CaaPolicies(CaaLookup);
        foreach (CtCertificateAggregate certificate in certificates
            .Where(static certificate => certificate.ValidityStatus is CtCertificateValidityStatus.Active or CtCertificateValidityStatus.NotYetValid && certificate.IssuerName.Length > 0)
            .OrderByDescending(static certificate => certificate.EntryTimestampUtc ?? certificate.NotBeforeUtc))
        {
            CertificateIssuerIdentity issuer = CertificateIssuerClassifier.Classify(certificate.IssuerName);
            IReadOnlyList<string> identities = CertificateCaaIdentities.For(issuer);
            if (ExpectedIssuers.Count > 0)
            {
                // The caller's list replaces the CAA policy, which may have changed since the certificate was issued.
                if (!ExpectedIssuers.Any(expected => IsIssuer(expected, issuer, identities)))
                {
                    found.Add(Describe(certificate, issuer, UnexpectedCertificateReason.IssuerNotExpected, SeriesName(certificate, Subject), ExpectedIssuers.ToArray(), null));
                }

                continue;
            }

            if (identities.Count == 0)
            {
                continue;
            }

            foreach (string name in NamesUnderDomain(certificate))
            {
                CaaPolicy? policy = await policies.ForNameAsync(name, cancellationToken).ConfigureAwait(false);
                if (policy != null && !policy.Allows(name, identities))
                {
                    found.Add(Describe(certificate, issuer, UnexpectedCertificateReason.NotAllowedByCaa, name, policy.AllowedFor(name), policy.Name));
                    break;
                }
            }
        }

        UnexpectedCertificates = found;
        CaaComparisonFailureReason = policies.FailureReason;
        // An older certificate may predate the CAA policy, so it is reported apart from the recent ones.
        foreach (var group in found.GroupBy(certificate => (certificate.Reason, Old: certificate.Reason == UnexpectedCertificateReason.NotAllowedByCaa
            && !(certificate.IssuedUtc > now.AddDays(-RecentIssuanceDays)))))
        {
            Assessments.Add(UnexpectedAssessment(group.Key.Reason, group.Key.Old, group.ToList(), Subject));
        }

        if (CaaComparisonFailureReason != null)
        {
            Assessments.Add(new Assessment
            {
                Severity = AssessmentSeverity.Info,
                Category = "CT Timeline",
                Code = CtTimelineCodes.CaaNotCompared,
                Target = Subject,
                Message = $"Not every certificate could be compared with the CAA policy: {CaaComparisonFailureReason}"
            });
        }
    }

    private static Assessment UnexpectedAssessment(UnexpectedCertificateReason reason, bool old, List<UnexpectedCertificate> certificates, string? subject)
    {
        bool caa = reason == UnexpectedCertificateReason.NotAllowedByCaa;
        string[] issuers = certificates.GroupBy(static certificate => certificate.Issuer)
            .Select(static group => $"{group.Key} ({string.Join(", ", group.Select(static certificate => certificate.Name).Distinct(StringComparer.OrdinalIgnoreCase).Take(3))})")
            .Take(5).ToArray();
        return new Assessment
        {
            Severity = old ? AssessmentSeverity.Info : AssessmentSeverity.Warning,
            Category = "CT Timeline",
            Code = CtTimelineCodes.UnexpectedIssuer,
            Target = subject,
            Message = $"{certificates.Count} valid certificate{(certificates.Count == 1 ? " comes" : "s come")} from an issuer that is not "
                + $"{(caa ? "allowed by the CAA policy" : "expected")}: {string.Join(", ", issuers)}."
                + (old ? " CAA applies when a certificate is issued, so an older certificate can be legitimate." : string.Empty)
        };
    }

    private static UnexpectedCertificate Describe(CtCertificateAggregate certificate, CertificateIssuerIdentity issuer, UnexpectedCertificateReason reason,
        string name, IReadOnlyList<string> allowed, string? policyName) => new()
    {
        Name = name,
        Reason = reason,
        Issuer = issuer.NormalizedName,
        IssuerName = certificate.IssuerName,
        Allowed = allowed,
        PolicyName = policyName,
        IssuedUtc = certificate.EntryTimestampUtc ?? certificate.NotBeforeUtc,
        NotAfterUtc = certificate.NotAfterUtc,
        SerialNumber = certificate.SerialNumber,
        EntryIds = certificate.EntryIds.ToArray()
    };

    private static bool IsIssuer(string expected, CertificateIssuerIdentity issuer, IReadOnlyList<string> identities)
    {
        string value = expected.Trim();
        return new[] { issuer.NormalizedName, issuer.AuthorityFamily, issuer.Organization, issuer.CommonName }.Concat(identities)
            .Any(name => string.Equals(name, value, StringComparison.OrdinalIgnoreCase));
    }

    private IEnumerable<string> NamesUnderDomain(CtCertificateAggregate certificate) =>
        new[] { certificate.CommonName }.Concat(certificate.Names)
            .Select(static name => name.Trim().TrimEnd('.').ToLowerInvariant())
            .Where(name => string.Equals(name, Subject, StringComparison.OrdinalIgnoreCase) || name.EndsWith("." + Subject, StringComparison.OrdinalIgnoreCase))
            .Distinct(StringComparer.Ordinal);

    /// <summary>The CAA records that apply to a name, wherever they are published.</summary>
    private sealed class CaaPolicy
    {
        private readonly bool _restricted;
        private readonly bool _restrictedWildcard;
        private readonly List<string> _issuers;
        private readonly List<string> _wildcardIssuers;

        internal CaaPolicy(string name, CAAAnalysis records)
        {
            Name = name;
            _restricted = records.AnalysisResults.Any(static record => record.Tag == CAATagType.Issue);
            _restrictedWildcard = records.AnalysisResults.Any(static record => record.Tag is CAATagType.Issue or CAATagType.IssueWildcard);
            _issuers = records.CanIssueCertificatesForDomain;
            _wildcardIssuers = records.CanIssueWildcardCertificatesForDomain;
        }

        internal string Name { get; }

        internal IReadOnlyList<string> AllowedFor(string name) => IsWildcard(name) ? _wildcardIssuers : _issuers;

        internal bool Allows(string name, IReadOnlyList<string> identities) =>
            !(IsWildcard(name) ? _restrictedWildcard : _restricted)
            || AllowedFor(name).Any(issuer => identities.Contains(issuer.TrimEnd('.'), StringComparer.OrdinalIgnoreCase));

        private static bool IsWildcard(string name) => name.StartsWith("*.", StringComparison.Ordinal);
    }

    /// <summary>Finds the policy of a name the way an authority does: at the name itself, then at each parent.</summary>
    private sealed class CaaPolicies
    {
        private static readonly CaaPolicy Unrestricted = new(string.Empty, new CAAAnalysis());
        private readonly Func<string, CancellationToken, Task<DnsAnswer[]>>? _lookup;
        private readonly Dictionary<string, CaaPolicy?> _known = new(StringComparer.OrdinalIgnoreCase);
        private int _lookups;
        private int _failures;

        internal CaaPolicies(Func<string, CancellationToken, Task<DnsAnswer[]>>? lookup)
        {
            _lookup = lookup;
        }

        internal string? FailureReason { get; private set; }

        /// <summary>Returns null when the policy is not known.</summary>
        internal async Task<CaaPolicy?> ForNameAsync(string name, CancellationToken cancellationToken)
        {
            if (_lookup == null)
            {
                return null;
            }

            if (name.StartsWith("*.", StringComparison.Ordinal))
            {
                name = name.Substring(2);
            }

            if (_known.TryGetValue(name, out CaaPolicy? known))
            {
                return known;
            }

            // Servers that do not answer would otherwise cost a timeout for every name.
            if (_failures >= MaxFailedLookups)
            {
                return null;
            }

            CaaPolicy? policy;
            try
            {
                if (++_lookups > MaxPolicyLookups)
                {
                    throw new InvalidOperationException($"more than {MaxPolicyLookups} names have to be looked up.");
                }

                DnsAnswer[] answers = await _lookup(name, cancellationToken).ConfigureAwait(false);
                DnsAnswer[] records = answers.Where(static answer => answer.Type == DnsRecordType.CAA).ToArray();
                int dot = name.IndexOf('.');
                if (records.Length > 0)
                {
                    var analysis = new CAAAnalysis { Subject = name };
                    await analysis.AnalyzeCAARecords(records, new InternalLogger(false)).ConfigureAwait(false);
                    // An alias can lead to records of another name, which is then the one to change.
                    string owner = string.IsNullOrWhiteSpace(analysis.DomainName) ? name : analysis.DomainName!.TrimEnd('.');
                    policy = new CaaPolicy(owner, analysis);
                    if (analysis.AnalysisResults.Any(static record => record.Invalid))
                    {
                        // It is not clear what such a policy allows.
                        FailureReason ??= $"a CAA record of {owner} cannot be read.";
                        policy = null;
                    }
                }
                else
                {
                    policy = dot < 0 ? Unrestricted : await ForNameAsync(name.Substring(dot + 1), cancellationToken).ConfigureAwait(false);
                }
            }
            catch (Exception ex) when (ex is not OperationCanceledException || !cancellationToken.IsCancellationRequested)
            {
                FailureReason ??= ex.Message;
                _failures++;
                policy = null;
            }

            _known[name] = policy;
            return policy;
        }
    }
}
