using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;

namespace DomainDetective.Reports;

/// <summary>Options for <see cref="DomainAssessmentBuilder"/>.</summary>
public sealed class DomainAssessmentOptions {
    /// <summary>Files check results without a domain, such as a blocklist check of an address, under this name instead of leaving them out.</summary>
    public string? NameWithoutDomain { get; set; }

    /// <summary>Report title.</summary>
    public string? Title { get; set; }

    /// <summary>Domain order: alphabetical (default) or order of first appearance in the input.</summary>
    public DomainOrder DomainOrder { get; set; } = DomainOrder.Alphabetical;

    /// <summary>Maximum rows or items kept per evidence block. Defaults to 500.</summary>
    public int MaxEvidenceRows { get; set; } = 500;

    /// <summary>Time recorded as the generation time. Defaults to now.</summary>
    public DateTimeOffset? GeneratedAtUtc { get; set; }

    /// <summary>
    /// Skips inputs that do not name a domain instead of listing them in
    /// <see cref="DomainAssessmentReport.UnassignedInputs"/>. Useful when converting every check of a health check,
    /// where checks that did not run have no subject.
    /// </summary>
    public bool IgnoreInputsWithoutDomain { get; set; }
}

/// <summary>
/// Builds a <see cref="DomainAssessmentReport"/> from DomainDetective view objects (the output of
/// <c>DomainDetective.Views.Converters.Convert(...)</c>), the same input every composition renderer takes.
/// </summary>
public static class DomainAssessmentBuilder {
    /// <summary>Builds the assessment for the given views.</summary>
    /// <param name="items">View objects, optionally nested in lists.</param>
    /// <param name="options">Optional settings.</param>
    /// <returns>The assessment report.</returns>
    public static DomainAssessmentReport Build(IReadOnlyList<object> items, DomainAssessmentOptions? options = null) {
        options ??= new DomainAssessmentOptions();
        int maxRows = Math.Max(1, options.MaxEvidenceRows);
        var report = new DomainAssessmentReport {
            Title = string.IsNullOrWhiteSpace(options.Title) ? "Domain assessment" : options.Title!.Trim(),
            GeneratedAtUtc = options.GeneratedAtUtc ?? DateTimeOffset.UtcNow
        };

        var domains = new Dictionary<string, DomainAssessment>(StringComparer.OrdinalIgnoreCase);
        var firstSeen = new List<string>();
        var leftovers = new List<(string Domain, AssessmentEvidenceInfo Info)>();
        var websiteCertificates = new List<ChromeP256Site>();
        var renewalSeries = new List<CertificateRenewalSeries>();
        bool renewalHistoryPartial = false;
        bool renewalEvaluated = false;
        var postQuantum = new List<(string Domain, PostQuantumKeyExchange Result)>();
        // Domains a run reported as nonexistent, with the checks that a later run did after that.
        var missingDomains = new Dictionary<DomainAssessment, HashSet<CheckAssessment>>();
        var leftoversBeforeMissing = new Dictionary<DomainAssessment, int>();
        foreach (object item in CompositionUtilities.Flatten(items ?? Array.Empty<object>())) {
            // Findings no check view carried belong to the check they name; they are placed once every check exists.
            if (item is AssessmentEvidenceInfo evidenceInfo) {
                string? owner = NormalizeDomain(evidenceInfo.Subject);
                if (owner == null) continue;
                if (!domains.ContainsKey(owner)) {
                    domains[owner] = new DomainAssessment { Domain = owner };
                    firstSeen.Add(owner);
                }
                leftovers.Add((owner, evidenceInfo));
                continue;
            }
            if (item is DomainDetective.Views.DomainNotFoundInfo notFound) {
                if (NormalizeDomain(notFound.Subject) is not { } missing) continue;
                if (!domains.TryGetValue(missing, out DomainAssessment? owner)) {
                    owner = new DomainAssessment { Domain = missing };
                    domains[missing] = owner;
                    firstSeen.Add(missing);
                }
                owner.NotFound = true;
                missingDomains[owner] = new HashSet<CheckAssessment>();
                leftoversBeforeMissing[owner] = leftovers.Count;
                continue;
            }
            if (item is DomainDetective.Views.DomainRiskProfileInfo riskProfile) {
                string? profileDomain = NormalizeDomain(riskProfile.Subject);
                if (profileDomain == null) continue;
                if (!domains.TryGetValue(profileDomain, out DomainAssessment? owner)) {
                    owner = new DomainAssessment { Domain = profileDomain };
                    domains[profileDomain] = owner;
                    firstSeen.Add(profileDomain);
                }
                // Several runs for one domain (one check at a time, say) each bring a profile; keep the one that saw the
                // most evidence rather than whichever came last.
                if (owner.RiskProfile == null || riskProfile.Profile.EvidenceScore >= owner.RiskProfile.EvidenceScore) {
                    owner.RiskProfile = riskProfile.Profile;
                }
                continue;
            }
            DomainAssessmentViewReader reader = DomainAssessmentViewReader.For(item.GetType());
            string? domain = reader.IsView ? NormalizeDomain(reader.Subject(item)) ?? options.NameWithoutDomain : null;
            if (domain == null) {
                if (!options.IgnoreInputsWithoutDomain) report.UnassignedInputs.Add(item.GetType().Name);
                continue;
            }
            if (!domains.TryGetValue(domain, out DomainAssessment? assessment)) {
                assessment = new DomainAssessment { Domain = domain };
                domains[domain] = assessment;
                firstSeen.Add(domain);
            }
            CheckAssessment check = AddView(assessment, item, reader);
            // Results that follow the statement come from a newer run, which found the domain again: they replace the older
            // ones of the same check and are graded as usual.
            if (check.Check.HasValue && item is not DomainDetective.Views.CheckFailureInfo
                && missingDomains.TryGetValue(assessment, out HashSet<CheckAssessment>? newer)) {
                if (newer.Add(check)) check.Sources.RemoveRange(0, check.Sources.Count - 1);
                if (IsConclusive(item, check.Check)) {
                    // A later answer also makes up for a lookup that failed.
                    check.Sources.RemoveAll(view => !IsConclusive(view, check.Check));
                    // A name can be registered and still be missing from DNS, for example while it is on hold.
                    if (check.Check is not (HealthCheckType.WHOIS or HealthCheckType.RDAP)) assessment.NotFound = false;
                }
            }
            if (WebsiteCertificate(item) is { } certificate) {
                websiteCertificates.Add(ChromeP256Exposure.Site(domain, certificate));
            }
            if (WebsiteReadiness(item) is { } readiness) {
                postQuantum.Add((domain, readiness));
            }
            // The view shows a compact row per series; the summary reads the full results from the analysis behind it.
            if (item is DomainDetective.Views.CtTimelineInfo { QuerySucceeded: true, Raw: { } analysis } timeline) {
                renewalEvaluated = true;
                renewalSeries.AddRange(analysis.RenewalSeries);
                renewalHistoryPartial |= timeline.ResultsCapped || timeline.PartialResults || analysis.CurrentCertificatesFailureReason != null;
            }
        }

        IEnumerable<string> order = options.DomainOrder == DomainOrder.Alphabetical
            ? firstSeen.OrderBy(static d => d, StringComparer.OrdinalIgnoreCase)
            : firstSeen;
        for (int i = 0; i < leftovers.Count; i++) {
            var (owner, info) = leftovers[i];
            if (!domains.TryGetValue(owner, out DomainAssessment? target)) continue;
            // Findings from before the domain was missing do not belong to a check that ran again afterwards.
            bool older = leftoversBeforeMissing.TryGetValue(target, out int count) && i < count;
            PlaceLeftovers(target, info, older ? missingDomains[target] : null);
        }
        foreach (string name in order) {
            DomainAssessment domain = domains[name];
            foreach (CheckAssessment check in domain.Checks) Finish(check, maxRows);
            SetAsideUnusedMail(domain);
            if (missingDomains.TryGetValue(domain, out HashSet<CheckAssessment>? newer)) {
                foreach (CheckAssessment check in domain.Checks) {
                    if (domain.NotFound || !newer.Contains(check)) SetAside(check);
                }
            }
            Score(domain);
            report.Domains.Add(domain);
        }

        int[] scores = report.Domains.Where(static d => d.Score.HasValue).Select(static d => d.Score!.Value).ToArray();
        report.Score = scores.Length == 0 ? null : (int)Math.Round(scores.Average(), MidpointRounding.AwayFromZero);
        report.Coverage = DomainAssessmentCatalog.ScoreCoverage(report.Domains.SelectMany(static d => d.Checks));
        report.Grade = DomainAssessmentCatalog.GradeFor(report.Score);
        report.ChromeP256 = websiteCertificates.Count == 0 ? null : ChromeP256Exposure.Summarize(websiteCertificates);
        if (renewalEvaluated) {
            report.RenewalCadence = CertificateRenewalSummary.Summarize(renewalSeries, report.GeneratedAtUtc);
            report.RenewalCadence.HistoryPartial = renewalHistoryPartial;
        }
        PostQuantumReadinessSummary pq = PostQuantumReadinessSummary.Summarize(postQuantum);
        report.PostQuantum = pq.Evaluated + pq.Unknown == 0 ? null : pq;
        AssessmentText.Clean(report);
        return report;
    }

    // The HTTPS website certificate a view carries; the Chrome P-256 verdict applies to these only, not to mail or FTP TLS.
    private static DomainDetective.Views.CertificateInfo? WebsiteCertificate(object item) => item switch {
        DomainDetective.Views.CertificateInfo certificate => certificate,
        DomainDetective.Views.WebsiteInfo website => website.Certificate,
        _ => null
    };

    // A website view carries its own readiness result, also when it holds no nested certificate view.
    private static PostQuantumKeyExchange? WebsiteReadiness(object item) => item switch {
        DomainDetective.Views.CertificateInfo certificate => certificate.PostQuantumKeyExchange,
        DomainDetective.Views.WebsiteInfo website when website.PostQuantumKeyExchange.Status != PostQuantumKeyExchangeStatus.NotEvaluated
            => website.PostQuantumKeyExchange,
        DomainDetective.Views.WebsiteInfo website => website.Certificate?.PostQuantumKeyExchange,
        _ => null
    };

    /// <summary>Normalizes a view subject (domain, host or URL) to the domain it belongs to.</summary>
    internal static string? NormalizeDomain(string? subject) {
        if (string.IsNullOrWhiteSpace(subject)) return null;
        string value = subject!.Trim();
        if (Uri.TryCreate(value, UriKind.Absolute, out Uri? uri) && !string.IsNullOrEmpty(uri.Host) && value.IndexOf("://", StringComparison.Ordinal) > 0) {
            value = uri.Host;
        }
        value = value.TrimEnd('.').ToLowerInvariant();
        // Some views describe something other than a domain (ARC reports "Message Headers"); they have no domain. A quoted
        // mailbox name may contain spaces.
        bool quotedMailbox = value.StartsWith("\"", StringComparison.Ordinal) && value.IndexOf("\"@", StringComparison.Ordinal) > 0;
        if (value.Length == 0 || !quotedMailbox && value.Any(char.IsWhiteSpace)) return null;
        return value;
    }

    // Whether a view shows what DNS holds. A published SPF or DMARC record does, even when a lookup it leads to failed.
    private static bool IsConclusive(object view, HealthCheckType? check) {
        DomainAssessmentViewReader reader = DomainAssessmentViewReader.For(view.GetType());
        return reader.EvidenceComplete(view)
            && (check is HealthCheckType.SPF or HealthCheckType.DMARC || !reader.Assessments(view).Any(static a => a.Severity >= AssessmentSeverity.Warning && DescribesFailedLookup(a.Code, a.Message)));
    }

    private static CheckAssessment AddView(DomainAssessment domain, object view, DomainAssessmentViewReader reader) {
        HealthCheckType? kind = reader.Check(view);
        // Views built by hand (for example in PowerShell) often leave Check at its default, DMARC; the view type then
        // tells which check it is. A non-DMARC view whose type names no check is kept as its own, unnamed check.
        if (kind == default(HealthCheckType) && view is not DomainDetective.Views.CheckFailureInfo &&
            !view.GetType().Name.StartsWith("Dmarc", StringComparison.OrdinalIgnoreCase)) {
            kind = InferCheck(view.GetType());
        }
        AnalysisArea area = reader.Area(view) ?? AnalysisArea.General;
        if (area == AnalysisArea.General && kind.HasValue) area = DomainDetective.Views.Converters.AreaFor(kind.Value);
        string key = kind?.ToString().ToLowerInvariant() ?? KeyFromType(view.GetType());
        (string Key, string Title, AnalysisArea Area) described = default;
        if (!kind.HasValue && DescriptiveViews.TryGetValue(view.GetType().Name, out described)) {
            key = described.Key;
            area = described.Area;
        }
        CheckAssessment? check = domain.Checks.FirstOrDefault(c => c.Key == key);
        if (check == null) {
            (string title, string? longTitle) = kind.HasValue ? DomainAssessmentCatalog.TitleFor(kind.Value)
                : described.Title != null ? (described.Title, null)
                : (DomainAssessmentViewReader.Humanize(key), null);
            CheckDescription? description = kind.HasValue ? CheckDescriptions.Get(kind.Value) : null;
            check = new CheckAssessment {
                Key = key,
                Check = kind,
                Title = title,
                LongTitle = longTitle,
                Description = description?.Summary,
                Remediation = description?.Remediation,
                Area = area,
                // Views that name no check (aggregates such as DomainOverallInfo, time series) describe, not grade.
                Scored = kind.HasValue && DomainAssessmentCatalog.IsScored(kind.Value),
                Weight = kind.HasValue ? DomainAssessmentCatalog.WeightFor(kind.Value) : 1
            };
            if (!string.IsNullOrWhiteSpace(description?.RfcLink)) check.References.Add(description!.RfcLink!);
            domain.Checks.Add(check);
        }
        check.Sources.Add(view);
        return check;
    }

    // Views that describe history rather than one check (imported reports, drift over time); informational, but named.
    private static readonly Dictionary<string, (string Key, string Title, AnalysisArea Area)> DescriptiveViews = new(StringComparer.Ordinal) {
        ["DmarcAggregateTimeSeriesInfo"] = ("dmarc-reports", "DMARC aggregate reports", AnalysisArea.Mail),
        ["DmarcAggregateSummaryInfo"] = ("dmarc-summary", "DMARC aggregate summary", AnalysisArea.Mail),
        ["TlsRptReportsTimeSeriesInfo"] = ("tlsrpt-reports", "TLS-RPT reports", AnalysisArea.Mail),
        ["RegistrationDriftInfo"] = ("registration-drift", "Registration changes", AnalysisArea.Security),
        ["DesiredStateInfo"] = (DesiredStateAreaModule.Key, "Desired state", AnalysisArea.General)
    };

    // View types whose name does not spell their check.
    private static readonly Dictionary<string, HealthCheckType> AliasedViews = new(StringComparer.Ordinal) {
        ["Microsoft365TenantInfo"] = HealthCheckType.MICROSOFT365
    };

    private static readonly System.Collections.Concurrent.ConcurrentDictionary<Type, HealthCheckType?> InferredChecks = new();

    /// <summary>Check named by a view type: <c>SpfRecordInfo</c> is SPF, <c>MxInfo</c> is MX, <c>WildcardDnsInfo</c> is WILDCARDDNS.</summary>
    private static HealthCheckType? InferCheck(Type type) => InferredChecks.GetOrAdd(type, static t => {
        if (AliasedViews.TryGetValue(t.Name, out HealthCheckType aliased)) return aliased;
        string key = KeyFromType(t);
        foreach (string candidate in new[] { key, Strip(key, "record"), Strip(key, "status"), Strip(Strip(key, "record"), "status") }) {
            if (Enum.TryParse(candidate, ignoreCase: true, out HealthCheckType check) && Enum.IsDefined(typeof(HealthCheckType), check)) return check;
        }
        return null;

        static string Strip(string value, string suffix)
            => value.Length > suffix.Length && value.EndsWith(suffix, StringComparison.Ordinal) ? value.Substring(0, value.Length - suffix.Length) : value;
    });

    private static string KeyFromType(Type type) {
        string name = type.Name;
        foreach (string suffix in new[] { "Info", "Summary", "View" }) {
            if (name.Length > suffix.Length && name.EndsWith(suffix, StringComparison.Ordinal)) {
                name = name.Substring(0, name.Length - suffix.Length);
                break;
            }
        }
        return name.ToLowerInvariant();
    }

    private static void Finish(CheckAssessment check, int maxRows) {
        var perSourceFacts = new List<List<CheckFact>>();
        var genericEvidence = new List<CheckEvidence>();
        foreach (object view in check.Sources) {
            DomainAssessmentViewReader reader = DomainAssessmentViewReader.For(view.GetType());
            check.EvidenceComplete &= reader.EvidenceComplete(view);
            foreach (Assessment assessment in reader.Assessments(view)) {
                if (string.IsNullOrWhiteSpace(assessment.Message)) continue;
                check.Findings.Add(new CheckFinding {
                    Severity = assessment.Severity,
                    IsEvidenceGap = DomainAssessmentViewReader.IsEvidenceGap(view, assessment),
                    Code = assessment.Code,
                    Message = assessment.Message.Trim(),
                    Target = assessment.Target
                });
            }
            AddDistinct(check.Positives, reader.Positives(view).Select(static p => string.IsNullOrWhiteSpace(p.Title) ? p.Code : p.Title));
            AddDistinct(check.Highlights, reader.Highlights(view));
            AddDistinct(check.References, reader.References(view));
            foreach (RecommendationAdvice advice in reader.Recommendations(view)) {
                if (check.Recommendations.Any(r => string.Equals(r.Code, advice.Code, StringComparison.OrdinalIgnoreCase) && string.Equals(r.Title, advice.Title, StringComparison.Ordinal))) continue;
                check.Recommendations.Add(ToGuidance(advice));
            }
            check.Summary ??= NullIfEmpty(reader.Summary(view));
            check.Narrative ??= DomainAssessmentNarratives.Resolve(view, reader);

            var facts = new List<CheckFact>();
            reader.ReadDetails(view, null, facts, genericEvidence, maxRows);
            perSourceFacts.Add(facts);
        }

        // A curated module replaces the generic property listing with the numbers and evidence that matter for the
        // check; checks without one (or with views the module does not know) keep the generic reading.
        IAssessmentAreaModule? module = AssessmentAreaModules.For(check);
        if (module != null && module.Describe(check, maxRows)) {
            perSourceFacts.Clear();
        } else {
            check.Evidence.AddRange(genericEvidence);
        }

        if (perSourceFacts.Count == 1) {
            check.Facts.AddRange(perSourceFacts[0]);
        } else if (perSourceFacts.Count > 1) {
            // Several results for one check (DKIM selectors, propagation servers): one row per result.
            var columns = perSourceFacts.SelectMany(static f => f).Select(static f => f.Label).Distinct(StringComparer.Ordinal).ToList();
            var table = new CheckEvidence { Title = check.Title + " results", Kind = CheckEvidenceKind.Table };
            table.Columns.AddRange(columns);
            foreach (List<CheckFact> facts in perSourceFacts) {
                table.Rows.Add(columns.Select(column => facts.FirstOrDefault(f => f.Label == column)?.Value ?? string.Empty).ToList());
            }
            check.Evidence.Insert(0, table);
        }

        // The same finding is often raised once per target and once without one; show it once with its targets.
        check.Findings = check.Findings
            .GroupBy(static f => (f.Severity, f.Code, f.Message, f.IsEvidenceGap))
            .Select(static g => new CheckFinding {
                Severity = g.Key.Severity,
                IsEvidenceGap = g.Key.IsEvidenceGap,
                Code = g.Key.Code,
                Message = g.Key.Message,
                Target = JoinTargets(g.Select(static f => f.Target))
            })
            .OrderByDescending(static f => f.Severity)
            .ThenBy(static f => DomainAssessmentCatalog.CanWait(f.Code))
            .ToList();
        if (check.Check == HealthCheckType.TYPOSQUATTING) JoinLookalikes(check);
        // Checks that only gather data (inventory, enrichment, discovery) never fail the domain: a lookup error in them is
        // missing evidence, not a finding about the domain.
        // A probe or lookup that did not finish says nothing about the domain: it is a check that couldn't run, shown in
        // grey, counted against confidence and kept out of the warnings and the things to fix.
        // SPF and DMARC decide this from the record itself: a failed include lookup behind a published record is a defect.
        bool ownGapRule = check.Check is HealthCheckType.SPF or HealthCheckType.DMARC;
        foreach (CheckFinding finding in check.Findings.Where(f => !ownGapRule && !f.IsEvidenceGap && f.Severity >= AssessmentSeverity.Warning && DescribesFailedLookup(f))) {
            finding.IsEvidenceGap = true;
            check.EvidenceComplete = false;
        }
        check.ErrorCount = check.Findings.Count(static f => !f.IsEvidenceGap && f.Severity == AssessmentSeverity.Error);
        check.WarningCount = check.Findings.Count(static f => !f.IsEvidenceGap && f.Severity == AssessmentSeverity.Warning);
        // Some views report counts without the individual assessments; the outcome must still reflect them. A gap finding on
        // the same check does not hide them: only the counts that became gaps (either way above) are taken off.
        if (check.ErrorCount == 0 && check.WarningCount == 0) {
            bool BecameGap(object view, Assessment a) => DomainAssessmentViewReader.IsEvidenceGap(view, a)
                || !ownGapRule && a.Severity >= AssessmentSeverity.Warning && DescribesFailedLookup(a.Code, a.Message);
            foreach (object view in check.Sources) {
                DomainAssessmentViewReader reader = DomainAssessmentViewReader.For(view.GetType());
                if (check.Check.HasValue && DomainAssessmentCatalog.GathersData(check.Check.Value)) continue;
                check.ErrorCount += Math.Max(0, reader.ErrorCount(view) - reader.Assessments(view).Count(a => a.Severity == AssessmentSeverity.Error && BecameGap(view, a)));
                check.WarningCount += Math.Max(0, reader.WarningCount(view) - reader.Assessments(view).Count(a => a.Severity == AssessmentSeverity.Warning && BecameGap(view, a)));
            }
        }
        // Revoked keys are neither good nor bad, but another defect in the records, such as invalid syntax, still counts.
        if (check.Check == HealthCheckType.DKIM && check.ErrorCount == 0 && check.WarningCount == 0 && check.Summary == AssessmentReportWording.DkimRevoked) {
            check.Scored = false;
        }
        // No CAA record at all means any certificate authority may issue: report that plainly, neither as a pass that
        // implies an issuer restriction nor as a failure.
        if (check.Check == HealthCheckType.CAA && check.ErrorCount == 0 && check.WarningCount == 0 && check.EvidenceComplete
            && check.Sources.OfType<DomainDetective.Views.CaaInfo>().Any()
            && check.Sources.OfType<DomainDetective.Views.CaaInfo>().All(static v => v.ValidRecords == 0 && v.InvalidRecords == 0)) {
            check.Scored = false;
            check.Summary = AssessmentReportWording.NoCaaPolicy;
        }
        // Records that only set reporting (iodef, contact) restrict no issuer: say so instead of claiming a restriction.
        else if (check.Check == HealthCheckType.CAA && check.ErrorCount == 0 && check.WarningCount == 0 && check.EvidenceComplete
            && check.Sources.OfType<DomainDetective.Views.CaaInfo>().Any()
            && check.Sources.OfType<DomainDetective.Views.CaaInfo>().All(static v => v.Records.Count > 0 && v.Records.All(CaaRecordOnlyReports))) {
            check.Scored = false;
            check.Summary = AssessmentReportWording.CaaReportingOnly;
        }
        // The same for TLS-RPT: an optional record that is not published is not a passing one.
        if (check.Check == HealthCheckType.TLSRPT && check.ErrorCount == 0 && check.WarningCount == 0 && check.EvidenceComplete
            && check.Sources.OfType<DomainDetective.Views.TlsRptInfo>().Any()
            && check.Sources.OfType<DomainDetective.Views.TlsRptInfo>().All(static v => !v.TlsRptRecordExists)) {
            check.Scored = false;
            check.Summary = AssessmentReportWording.NoTlsRptRecord;
        }
        // Nor is a route check without an address to look up, or one that found routes without any authorization.
        if (check.Check == HealthCheckType.RPKI && check.ErrorCount == 0 && check.WarningCount == 0 && check.EvidenceComplete
            && check.Sources.OfType<DomainDetective.Views.RpkiInfo>().Any()
            && check.Sources.OfType<DomainDetective.Views.RpkiInfo>().All(static v => !v.AllValid)) {
            check.Scored = false;
        }
        if (check.Check == HealthCheckType.SMIMEA && check.ErrorCount == 0 && check.WarningCount == 0 && check.EvidenceComplete
            && check.Sources.OfType<DomainDetective.Views.SmimeaRecordInfo>().Any()
            && check.Sources.OfType<DomainDetective.Views.SmimeaRecordInfo>().All(static v => v.NumberOfRecords == 0)) {
            check.Scored = false;
        }
        // A check of servers or addresses that found none looked at nothing, so it neither passed nor failed.
        bool examinedNothing = check.Scored && check.ErrorCount == 0 && check.WarningCount == 0 && check.EvidenceComplete
            && check.Sources.Count > 0 && check.Sources.All(ExaminedNothing);
        if (examinedNothing) {
            check.Scored = false;
            check.Summary = AssessmentReportWording.NothingToCheck;
        }
        // What a data-gathering check notices (a missing PTR, a short CT history) is context for the profile, not a fix
        // for the domain. Lookalike domains and exposed subdomains are the exceptions: they are something to act on.
        // Certificates renewed by hand are one too: shrinking lifetimes turn each one into a future outage. So are certificates
        // from an issuer the domain does not use.
        // A registration that is about to end, or that the registry has put on hold, takes the whole domain down.
        if (check.Check.HasValue && DomainAssessmentCatalog.GathersData(check.Check.Value)
            && check.Check is not (HealthCheckType.TYPOSQUATTING or HealthCheckType.SUBDOMAINS)) {
            check.WarningCount = check.Findings.Count(static f => !f.IsEvidenceGap && f.Severity == AssessmentSeverity.Warning
                && f.Code is ManualRenewalCode or UnexpectedIssuerCode or RdapExpirySoonCode or RdapHoldCode or WhoisExpirySoonCode);
        }
        check.Outcome = check.ErrorCount > 0 ? CheckOutcome.Error
            : check.WarningCount > 0 ? CheckOutcome.Warning
            : !check.EvidenceComplete ? CheckOutcome.Incomplete
            : check.Scored ? CheckOutcome.Pass
            : CheckOutcome.Info;
        // Missing evidence lowers coverage, never the score: a check that already shows errors or warnings keeps them.
        check.Score = !examinedNothing && check.EvidenceComplete || check.ErrorCount + check.WarningCount > 0
            ? DomainAssessmentCatalog.ScoreFor(check.ErrorCount, check.WarningCount) : null;
    }

    // Views of checks that visit servers or addresses, when there were none to visit.
    private static bool ExaminedNothing(object view) => view switch {
        DomainDetective.Views.ZoneTransferInfo v => v.TotalChecked == 0 && v.UnverifiedServers.Count == 0,
        DomainDetective.Views.OpenResolverInfo v => v.TotalChecked == 0,
        DomainDetective.Views.OpenRelayInfo v => v.TotalChecked == 0,
        DomainDetective.Views.FcrDnsInfo v => v.TotalChecked == 0,
        DomainDetective.Views.ReverseDnsInfo v => v.ResultsCount == 0,
        DomainDetective.Views.EdnsSupportSummary v => v.TotalChecked == 0,
        DomainDetective.Views.DnsOverTlsSummary v => v.PlannedEndpointCount == 0,
        DomainDetective.Views.DnsAmplificationSummary v => v.TotalChecked == 0,
        DomainDetective.Views.StartTlsInfo v => v.Servers.Count == 0,
        DomainDetective.Views.MailTlsInfo v => v.Servers.Count == 0,
        DomainDetective.Views.SmtpAuthInfo v => v.Servers.Count == 0,
        DomainDetective.Views.SmtpBannerInfo v => v.Servers.Count == 0,
        DomainDetective.Views.MailLatencyInfo v => v.Servers.Count == 0,
        DomainDetective.Views.DnsblInfo v => v.HostsChecked == 0,
        DomainDetective.Views.ThreatIntelInfo v => v.Listings.All(static l => l.State == nameof(ThreatIntelQueryState.NotQueried)),
        _ => false
    };

    // One warning per look-alike buries everything else; the check's evidence lists each of them with its details.
    private static void JoinLookalikes(CheckAssessment check) {
        const int named = 5;
        List<CheckFinding> active = check.Findings.Where(static f => f.Code == ActiveLookalikeCode).ToList();
        string[] domains = check.Sources.OfType<DomainDetective.Views.TyposquattingInfo>().SelectMany(static v => v.Candidates)
            .Where(static c => c.Resolves).Select(static c => c.Domain).Distinct(StringComparer.OrdinalIgnoreCase).ToArray();
        if (active.Count < 2 || domains.Length != active.Count) return;
        string more = domains.Length > named ? $" and {(domains.Length - named).ToString(CultureInfo.InvariantCulture)} more" : string.Empty;
        int position = check.Findings.IndexOf(active[0]);
        check.Findings.RemoveAll(active.Contains);
        check.Findings.Insert(position, new CheckFinding {
            Severity = active[0].Severity,
            Code = ActiveLookalikeCode,
            Message = $"{domains.Length.ToString(CultureInfo.InvariantCulture)} look-alike domains are in use: {string.Join(", ", domains.Take(named))}{more}"
        });
    }

    /// <summary>
    /// A domain that takes no part in mail needs no mail servers, transport policies or keys. A null MX says that it receives
    /// nothing; without any MX, an SPF record that only holds <c>-all</c> says so. The absence of such records is then
    /// context, not a defect. Records that are published, and SPF and DMARC, are still judged.
    /// </summary>
    private static void SetAsideUnusedMail(DomainAssessment domain) {
        bool sendsNone = domain.Checks.SelectMany(static c => c.Sources).OfType<DomainDetective.Views.SpfRecordInfo>().ToList() is { Count: > 0 } spf
            && spf.All(static v => v.SpfRecordExists && !v.MultipleSpfRecords && !v.PermError && AuthorizesNobody(v.SpfRecord));
        CheckAssessment? mx = domain.Checks.FirstOrDefault(static c => c.Check == HealthCheckType.MX);
        List<DomainDetective.Views.MxInfo> views = mx?.Sources.OfType<DomainDetective.Views.MxInfo>().ToList() ?? new();
        // Results or name servers that disagree about whether the domain has mail servers prove nothing.
        if (mx == null || views.Count == 0 || views.Any(static v => !v.HasNullMx && (v.MxRecordExists || v.MxRecords.Count > 0))
            || mx.Findings.Any(static f => f.Code == MxDiffersCode)) return;
        // A null MX is a statement that was read, so a name server that did not answer takes nothing away from it. Without any
        // MX the conclusion rests on what was not found, and that needs complete evidence, also from every name server.
        List<CheckFinding> nullMxFindings = mx.Findings.Where(static f => f.Code == NullMxCode).ToList();
        bool nullMx = nullMxFindings.Count > 0 && nullMxFindings.All(static f => f.Severity == AssessmentSeverity.Info);
        bool noMx = mx.EvidenceComplete && views.All(static v => !v.MxRrsetComparisonIncomplete) && mx.Findings.Any(static f => f.Code == NoMxCode && !f.IsEvidenceGap);
        if (!nullMx && !(noMx && sendsNone)) return;

        if (noMx) {
            SetAsideAbsence(mx, AssessmentReportWording.NoMailUsed, NoMxCode);
            if (mx.Outcome == CheckOutcome.Info) {
                mx.Metrics.Clear();
                mx.Metrics.Add(AreaText.Metric("Mail", "Not used", MetricState.Neutral, "no MX, and SPF authorizes no server"));
            }
        }
        foreach (CheckAssessment check in domain.Checks) {
            switch (check.Check) {
                case HealthCheckType.MTASTS: SetAsideAbsence(check, AssessmentReportWording.NoMailToProtect, NoMtaStsCode); break;
                case HealthCheckType.TLSRPT when AssessmentReportWording.IsNoTlsRptRecord(check):
                    foreach (CheckMetric metric in check.Metrics) metric.State = MetricState.Neutral;
                    DropAdvice(check);
                    check.Summary = AssessmentReportWording.NoMailToProtect;
                    break;
                case HealthCheckType.DANE when ChecksMailOnly(check): SetAsideAbsence(check, AssessmentReportWording.NoMailToProtect, NoDaneCode, UnsignedMxCode); break;
                case HealthCheckType.DKIM when sendsNone: SetAsideAbsence(check, AssessmentReportWording.NoMailToSign, NoDkimCode); break;
            }
        }
    }

    // The DANE check can also look at HTTPS and other services, which have nothing to do with mail.
    private static bool ChecksMailOnly(CheckAssessment dane) =>
        dane.Sources.OfType<DomainDetective.Views.DaneRecordInfo>().ToList() is { Count: > 0 } views
            && views.All(static v => v.QueriedPorts.Count > 0 ? v.QueriedPorts.All(static port => port is 25 or 465 or 587)
                : v.QueriedServiceTypes.Count > 0 && v.QueriedServiceTypes.All(static type => type == nameof(ServiceType.SMTP)));

    // Turns a check into context when a missing record is all it found.
    private static void SetAsideAbsence(CheckAssessment check, string summary, params string[] missingCodes) {
        List<CheckFinding> problems = check.Findings.Where(static f => f.Severity != AssessmentSeverity.Info).ToList();
        if (!check.EvidenceComplete || problems.Count == 0 || problems.Any(f => f.IsEvidenceGap || !missingCodes.Contains(f.Code))) return;
        foreach (CheckFinding finding in problems) finding.Severity = AssessmentSeverity.Info;
        foreach (CheckMetric metric in check.Metrics) {
            metric.State = MetricState.Neutral;
            metric.Note = null;
        }
        DropAdvice(check);
        check.Scored = false;
        check.Score = null;
        check.ErrorCount = 0;
        check.WarningCount = 0;
        check.Outcome = CheckOutcome.Info;
        check.Summary = summary;
    }

    // The narrative was written for the missing record and also asks to publish it.
    private static void DropAdvice(CheckAssessment check) {
        check.Recommendations.Clear();
        check.Narrative = null;
    }

    // Only the bare "-all" is certain without following includes; an explanation (exp=) authorizes nobody either.
    private static bool AuthorizesNobody(string record) {
        string[] terms = record.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries).Skip(1)
            .Where(static term => !term.StartsWith("exp=", StringComparison.OrdinalIgnoreCase)).ToArray();
        return terms.Length == 1 && string.Equals(terms[0], "-all", StringComparison.OrdinalIgnoreCase);
    }

    // Missing records of a domain that does not exist are not defects. Its registration still counts: a domain that is
    // expired or on hold disappears from DNS.
    private static void SetAside(CheckAssessment check) {
        check.Scored = false;
        check.Score = null;
        if (check.Check is HealthCheckType.RDAP or HealthCheckType.WHOIS) return;
        check.ErrorCount = 0;
        check.WarningCount = 0;
        check.Outcome = check.EvidenceComplete ? CheckOutcome.Info : CheckOutcome.Incomplete;
    }

    /// <summary>
    /// Orders a domain's checks and recomputes its score, grade, counts and area scores from them. Used when checks of
    /// different runs are combined, for example a monitoring run that refreshed some checks and kept the last results
    /// of the others.
    /// </summary>
    /// <param name="domain">Domain whose <see cref="DomainAssessment.Checks"/> are complete.</param>
    public static void Rescore(DomainAssessment domain) {
        if (domain == null) throw new ArgumentNullException(nameof(domain));
        Score(domain);
    }

    private static void Score(DomainAssessment domain) {
        domain.Checks = domain.Checks
            .OrderBy(static c => AreaIndex(c.Area))
            .ThenBy(static c => CanonicalIndex(c))
            .ThenBy(static c => c.Title, StringComparer.OrdinalIgnoreCase)
            .ToList();
        domain.Score = WeightedScore(domain.Checks);
        domain.Coverage = DomainAssessmentCatalog.ScoreCoverage(domain.Checks);
        domain.Grade = DomainAssessmentCatalog.GradeFor(domain.Score);
        domain.ErrorChecks = domain.Checks.Count(static c => c.Outcome == CheckOutcome.Error);
        domain.WarningChecks = domain.Checks.Count(static c => c.Outcome == CheckOutcome.Warning);
        domain.PassedChecks = domain.Checks.Count(static c => c.Outcome == CheckOutcome.Pass);
        domain.Areas = domain.Checks
            .GroupBy(static c => c.Area)
            .OrderBy(static g => AreaIndex(g.Key))
            .Select(static g => new AreaScore {
                Area = g.Key,
                Score = WeightedScore(g),
                Coverage = DomainAssessmentCatalog.ScoreCoverage(g),
                Incomplete = g.Where(static c => c.Scored && !c.EvidenceComplete).Select(static c => c.Title).ToList(),
                Checks = g.Count(),
                Attention = g.Count(static c => c.Outcome is CheckOutcome.Error or CheckOutcome.Warning)
            })
            .ToList();
    }

    private static int? WeightedScore(IEnumerable<CheckAssessment> checks) => DomainAssessmentCatalog.CombinedScore(checks);

    private static HealthCheckType? CategoryCheck(string category) {
        if (category.Length == 0) return null;
        if (string.Equals(category, "Certificate", StringComparison.OrdinalIgnoreCase)) return HealthCheckType.CERT;
        return Enum.TryParse(category.Replace(" ", string.Empty).Replace("-", string.Empty), true, out HealthCheckType kind) && Enum.IsDefined(typeof(HealthCheckType), kind)
            ? kind : null;
    }

    // "0 iodef \"mailto:…\"": the tag is the second field. Only reporting tags are known not to restrict issuance; any
    // other tag (issue, issuewild, an unknown critical tag) may.
    private static bool CaaRecordOnlyReports(string record) {
        string[] fields = record.Split((char[]?)null, 3, StringSplitOptions.RemoveEmptyEntries);
        string tag = fields.Length > 1 ? fields[1] : string.Empty;
        return tag.Equals("iodef", StringComparison.OrdinalIgnoreCase) || tag.Equals("contactemail", StringComparison.OrdinalIgnoreCase)
            || tag.Equals("contactphone", StringComparison.OrdinalIgnoreCase);
    }

    // Markers of a lookup or probe that did not finish. They name the acquisition, not the record, so an observed defect
    // ("missing glue", "key could not be validated") never matches.
    // CtTimelineCodes: the CT timeline findings that ask for a fix.
    internal const string ManualRenewalCode = "CTTL.ManualRenewal";
    internal const string UnexpectedIssuerCode = "CTTL.UnexpectedIssuer";
    // RdapCodes and WhoisCodes: the registration findings that ask for a fix.
    internal const string RdapExpirySoonCode = "RDAP.Expiry.Soon";
    internal const string RdapHoldCode = "RDAP.Status.Hold";
    internal const string WhoisExpirySoonCode = "WHOIS.Expiry.Soon";
    // TyposquattingCodes, MxCodes, MtaStsCodes, DaneCodes and DkimCodes: findings the report words or weighs itself.
    private const string ActiveLookalikeCode = "TYPOSQUAT.Variant.Active";
    private const string NoMxCode = "MX.Missing";
    private const string NullMxCode = "MX.NullMX.Present";
    private const string MxDiffersCode = "MX.RRSet.InconsistentAcrossNS";
    private const string NoMtaStsCode = "MTASTS.Record.Missing";
    private const string NoDaneCode = "DANE.NoRecords";
    // DANE needs signed MX records; without mail there is nothing to sign them for.
    private const string UnsignedMxCode = "DANE.MX.NotAuthenticated";
    private const string NoDkimCode = "DKIM.Record.Missing";

    private static readonly string[] FailedLookupCodes = { "QueryFailed", "Query.Failed", "ProbeFailed", "Probe.Failed", "LookupFailed", "Lookup.Failed", "Timeout", "Unreachable", "NotChecked", "Coverage.Incomplete",
        // The check itself did not run to its end.
        "Check.Failed", "Check.Canceled", "Check.NotRun" };

    private static readonly string[] FailedLookupPhrases = {
        "query failed", "probe failed", "lookup failed", "request failed", "timed out", "query did not complete",
        "did not complete; ", "was not checked", "error response", "query budget exhausted", "check failed for"
    };

    // A finding that reports a lookup or probe that did not finish, rather than something found about the domain.
    private static readonly string[] ObservedFailureCodes = { "TlsFailed", "DownloadFailed", "Download.Failed", "HttpStatus", "StatusCode" };

    private static bool DescribesFailedLookup(CheckFinding finding) => DescribesFailedLookup(finding.Code, finding.Message);

    private static bool DescribesFailedLookup(string? findingCode, string? findingMessage) {
        string code = findingCode ?? string.Empty;
        string message = findingMessage ?? string.Empty;
        // A failed TLS handshake or a logo that will not download is what the domain publishes, not a lookup we lost.
        foreach (string observed in ObservedFailureCodes) {
            if (code.IndexOf(observed, StringComparison.OrdinalIgnoreCase) >= 0) return false;
        }
        foreach (string marker in FailedLookupCodes) {
            if (code.IndexOf(marker, StringComparison.OrdinalIgnoreCase) >= 0) return true;
        }
        foreach (string marker in FailedLookupPhrases) {
            if (message.IndexOf(marker, StringComparison.OrdinalIgnoreCase) >= 0) return true;
        }
        return false;
    }

    /// <summary>
    /// Adds findings no check view carried to the check their category names. When that check has no view of its own,
    /// it is created under its real name and area (unscored, since only part of its evidence arrived); findings whose
    /// category names no check go to "Additional findings".
    /// </summary>
    private static void PlaceLeftovers(DomainAssessment domain, AssessmentEvidenceInfo info, HashSet<CheckAssessment>? replaced) {
        foreach (Assessment assessment in info.Assessments) {
            if (string.IsNullOrWhiteSpace(assessment.Message)) continue;
            string category = (assessment.Category ?? string.Empty).Trim();
            HealthCheckType? kind = CategoryCheck(category);
            string key = kind?.ToString().ToLowerInvariant() ?? "additional-findings";
            CheckAssessment? check = domain.Checks.FirstOrDefault(c => c.Key == key);
            if (check != null && replaced?.Contains(check) == true) continue;
            // An informational note on its own is not worth a check of its own.
            if (check == null && assessment.Severity == AssessmentSeverity.Info) continue;
            if (check == null) {
                (string title, string? longTitle) = kind.HasValue ? DomainAssessmentCatalog.TitleFor(kind.Value) : ("Additional findings", null);
                check = new CheckAssessment {
                    Key = key, Check = kind, Title = title, LongTitle = longTitle,
                    Area = kind.HasValue ? DomainDetective.Views.Converters.AreaFor(kind.Value) : AnalysisArea.General,
                    Scored = false
                };
                domain.Checks.Add(check);
            }
            if (check.Findings.Any(f => f.Code == assessment.Code && f.Message == assessment.Message.Trim())) continue;
            check.Findings.Add(new CheckFinding {
                Severity = assessment.Severity, Code = assessment.Code, Message = assessment.Message.Trim(), Target = assessment.Target
            });
        }
    }

    private static int AreaIndex(AnalysisArea area) {
        int index = -1;
        for (int i = 0; i < DomainAssessmentCatalog.AreaOrder.Count; i++) {
            if (DomainAssessmentCatalog.AreaOrder[i] == area) index = i;
        }
        return index < 0 ? int.MaxValue : index;
    }

    private static int CanonicalIndex(CheckAssessment check) {
        string? section = check.Check.HasValue ? SectionOrdering.SectionKeyFor(check.Check.Value) : null;
        if (section == null) return int.MaxValue;
        for (int i = 0; i < SectionOrdering.CanonicalSections.Count; i++) {
            if (string.Equals(SectionOrdering.CanonicalSections[i], section, StringComparison.OrdinalIgnoreCase)) return i;
        }
        return int.MaxValue;
    }

    private static CheckGuidance ToGuidance(RecommendationAdvice advice) {
        var guidance = new CheckGuidance {
            Code = NullIfEmpty(advice.Code),
            Title = string.IsNullOrWhiteSpace(advice.Title) ? advice.Code : advice.Title,
            Why = NullIfEmpty(advice.Why),
            How = NullIfEmpty(advice.How),
            Impact = NullIfEmpty(advice.Impact),
            Effort = advice.Effort.ToString(),
            Verify = NullIfEmpty(advice.Verify)
        };
        guidance.Links.AddRange(advice.Links.Where(static l => !string.IsNullOrWhiteSpace(l)));
        return guidance;
    }

    private static void AddDistinct(List<string> target, IEnumerable<string?> values) {
        foreach (string? value in values) {
            if (string.IsNullOrWhiteSpace(value)) continue;
            string trimmed = value!.Trim();
            if (!target.Contains(trimmed, StringComparer.OrdinalIgnoreCase)) target.Add(trimmed);
        }
    }

    private static string? JoinTargets(IEnumerable<string?> targets) {
        var distinct = targets.Where(static t => !string.IsNullOrWhiteSpace(t)).Select(static t => t!.Trim()).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
        return distinct.Count == 0 ? null : string.Join(", ", distinct);
    }

    private static string? NullIfEmpty(string? value) => string.IsNullOrWhiteSpace(value) ? null : value!.Trim();
}
