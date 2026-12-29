using System;
using System.Collections.Generic;
using System.Linq;

namespace DomainDetective.Reports;

/// <summary>
/// Decides when a check of an existing domain leaves the score, or a missing record is context instead of a defect. A lookup
/// without an answer, an answer that contradicts another one, and any other defect all keep the check as it is.
/// </summary>
/// <remarks>
/// What each exemption rests on, besides the check itself having complete evidence and no other defect:
/// <list type="bullet">
/// <item>Revoked DKIM keys: every selector answered (<see cref="DkimAreaModule"/> marks the check incomplete otherwise).</item>
/// <item>No CAA, TLS-RPT or SMIMEA record, or no route authorization: nothing more.</item>
/// <item>Null MX: every result holds it, and no name server that answered publishes something else.</item>
/// <item>No MX: no result holds one, every name server answered the same, and SPF authorizes nobody.</item>
/// <item>Missing MTA-STS, TLS-RPT and mail-only DANE: a null MX or no MX, as above.</item>
/// <item>Missing DKIM: the same, and SPF authorizes nobody.</item>
/// </list>
/// </remarks>
internal static class DomainAssessmentExemptions {
    /// <summary>
    /// Leaves a check without a problem out of the score when it is neither good nor bad. Returns true when the check had
    /// nothing to look at.
    /// </summary>
    public static bool LeaveUnscored(CheckAssessment check) {
        if (check.ErrorCount > 0 || check.WarningCount > 0 || !check.EvidenceComplete) {
            return false;
        }
        // Revoked keys are neither good nor bad.
        if (check.Check == HealthCheckType.DKIM && check.Summary == AssessmentReportWording.DkimRevoked) {
            check.Scored = false;
        }
        // No CAA record at all means any certificate authority may issue: report that plainly, neither as a pass that
        // implies an issuer restriction nor as a failure.
        if (check.Check == HealthCheckType.CAA && check.Sources.OfType<DomainDetective.Views.CaaInfo>().Any()
            && check.Sources.OfType<DomainDetective.Views.CaaInfo>().All(static v => v.ValidRecords == 0 && v.InvalidRecords == 0)) {
            check.Scored = false;
            check.Summary = AssessmentReportWording.NoCaaPolicy;
        }
        // Records that only set reporting (iodef, contact) restrict no issuer: say so instead of claiming a restriction.
        else if (check.Check == HealthCheckType.CAA && check.Sources.OfType<DomainDetective.Views.CaaInfo>().Any()
            && check.Sources.OfType<DomainDetective.Views.CaaInfo>().All(static v => v.Records.Count > 0 && v.Records.All(CaaRecordOnlyReports))) {
            check.Scored = false;
            check.Summary = AssessmentReportWording.CaaReportingOnly;
        }
        // The same for TLS-RPT: an optional record that is not published is not a passing one.
        if (check.Check == HealthCheckType.TLSRPT && check.Sources.OfType<DomainDetective.Views.TlsRptInfo>().Any()
            && check.Sources.OfType<DomainDetective.Views.TlsRptInfo>().All(static v => !v.TlsRptRecordExists)) {
            check.Scored = false;
            check.Summary = AssessmentReportWording.NoTlsRptRecord;
        }
        // Nor is a route check without an address to look up, or one that found routes without any authorization.
        if (check.Check == HealthCheckType.RPKI && check.Sources.OfType<DomainDetective.Views.RpkiInfo>().Any()
            && check.Sources.OfType<DomainDetective.Views.RpkiInfo>().All(static v => !v.AllValid)) {
            check.Scored = false;
        }
        if (check.Check == HealthCheckType.SMIMEA && check.Sources.OfType<DomainDetective.Views.SmimeaRecordInfo>().Any()
            && check.Sources.OfType<DomainDetective.Views.SmimeaRecordInfo>().All(static v => v.NumberOfRecords == 0)) {
            check.Scored = false;
        }
        // A check of servers or addresses that found none looked at nothing, so it neither passed nor failed.
        bool examinedNothing = check.Scored && check.Sources.Count > 0 && check.Sources.All(ExaminedNothing);
        if (examinedNothing) {
            check.Scored = false;
            check.Summary = AssessmentReportWording.NothingToCheck;
        }
        return examinedNothing;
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

    /// <summary>
    /// A domain that takes no part in mail needs no mail servers, transport policies or keys. A null MX says that it receives
    /// nothing; without any MX, an SPF record that only holds <c>-all</c> says so. The absence of such records is then
    /// context, not a defect. Records that are published, and SPF and DMARC, are still judged.
    /// </summary>
    public static void SetAsideUnusedMail(DomainAssessment domain) {
        bool sendsNone = domain.Checks.SelectMany(static c => c.Sources).OfType<DomainDetective.Views.SpfRecordInfo>().ToList() is { Count: > 0 } spf
            && spf.All(static v => v.SpfRecordExists && !v.MultipleSpfRecords && !v.PermError && AuthorizesNobody(v.SpfRecord));
        CheckAssessment? mx = domain.Checks.FirstOrDefault(static c => c.Check == HealthCheckType.MX);
        if (mx == null) {
            return;
        }
        bool noMx = SaysNoMx(mx) && sendsNone;
        if (!noMx && !SaysNullMx(mx)) {
            return;
        }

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
                    foreach (CheckMetric metric in check.Metrics) {
                        metric.State = MetricState.Neutral;
                    }
                    DropAdvice(check);
                    check.Summary = AssessmentReportWording.NoMailToProtect;
                    break;
                case HealthCheckType.DANE when ChecksMailOnly(check): SetAsideAbsence(check, AssessmentReportWording.NoMailToProtect, NoDaneCode, UnsignedMxCode); break;
                case HealthCheckType.DKIM when sendsNone: SetAsideAbsence(check, AssessmentReportWording.NoMailToSign, NoDkimCode); break;
            }
        }
    }

    // A null MX is a statement that was read, so a name server that did not answer takes nothing away from it.
    private static bool SaysNullMx(CheckAssessment mx) => MxResults(mx) is { Count: > 0 } results && results.All(static v => v.HasNullMx)
        && mx.Findings.Where(static f => f.Code == NullMxCode).ToList() is { Count: > 0 } found
        // It is a warning when other MX records are published next to it.
        && found.All(static f => f.Severity == AssessmentSeverity.Info);

    // Without any MX the conclusion rests on what was not found, so the resolver and every name server must have answered.
    private static bool SaysNoMx(CheckAssessment mx) => mx.EvidenceComplete && MxResults(mx) is { Count: > 0 } results
        && results.All(static v => !v.HasNullMx && !v.MxRecordExists && v.MxRecords.Count == 0 && !v.MxRrsetComparisonIncomplete)
        && mx.Findings.Any(static f => f.Code == NoMxCode && !f.IsEvidenceGap);

    // None when a name server contradicts the resolver or another name server: then nothing is certain about the domain's mail.
    private static List<DomainDetective.Views.MxInfo> MxResults(CheckAssessment mx) {
        List<DomainDetective.Views.MxInfo> results = mx.Sources.OfType<DomainDetective.Views.MxInfo>().ToList();
        if (results.Any(static v => v.MxRrsetMatchesNameServers == false) || mx.Findings.Any(static f => f.Code == MxDiffersCode)) {
            results.Clear();
        }
        return results;
    }

    // The DANE check can also look at HTTPS and other services, which have nothing to do with mail.
    private static bool ChecksMailOnly(CheckAssessment dane) =>
        dane.Sources.OfType<DomainDetective.Views.DaneRecordInfo>().ToList() is { Count: > 0 } views
            && views.All(static v => v.QueriedPorts.Count > 0 ? v.QueriedPorts.All(static port => port is 25 or 465 or 587)
                : v.QueriedServiceTypes.Count > 0 && v.QueriedServiceTypes.All(static type => type == nameof(ServiceType.SMTP)));

    // Turns a check into context when a missing record is all it found.
    private static void SetAsideAbsence(CheckAssessment check, string summary, params string[] missingCodes) {
        List<CheckFinding> problems = check.Findings.Where(static f => f.Severity != AssessmentSeverity.Info).ToList();
        if (!check.EvidenceComplete || problems.Count == 0 || problems.Any(f => f.IsEvidenceGap || !missingCodes.Contains(f.Code))) {
            return;
        }
        foreach (CheckFinding finding in problems) {
            finding.Severity = AssessmentSeverity.Info;
        }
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

    // "0 iodef \"mailto:…\"": the tag is the second field. Only reporting tags are known not to restrict issuance; any
    // other tag (issue, issuewild, an unknown critical tag) may.
    private static bool CaaRecordOnlyReports(string record) {
        string[] fields = record.Split((char[]?)null, 3, StringSplitOptions.RemoveEmptyEntries);
        string tag = fields.Length > 1 ? fields[1] : string.Empty;
        return tag.Equals("iodef", StringComparison.OrdinalIgnoreCase) || tag.Equals("contactemail", StringComparison.OrdinalIgnoreCase)
            || tag.Equals("contactphone", StringComparison.OrdinalIgnoreCase);
    }

    // MxCodes, MtaStsCodes, DaneCodes and DkimCodes.
    private const string NoMxCode = "MX.Missing";
    private const string NullMxCode = "MX.NullMX.Present";
    private const string MxDiffersCode = "MX.RRSet.InconsistentAcrossNS";
    private const string NoMtaStsCode = "MTASTS.Record.Missing";
    private const string NoDaneCode = "DANE.NoRecords";
    // DANE needs signed MX records; without mail there is nothing to sign them for.
    private const string UnsignedMxCode = "DANE.MX.NotAuthenticated";
    private const string NoDkimCode = "DKIM.Record.Missing";
}
