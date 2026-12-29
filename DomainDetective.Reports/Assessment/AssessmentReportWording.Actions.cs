using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Text.RegularExpressions;

namespace DomainDetective.Reports;

/// <summary>What to do about a finding, and the one-line verdict at the top of a report.</summary>
public static partial class AssessmentReportWording {
    // Named after the first problem of a check, so the title and the finding next to it speak about the same thing.
    private static readonly Dictionary<string, string> ActionTitles = new(StringComparer.Ordinal) {
        ["SPF.Record.Missing"] = "Publish an SPF record",
        ["DMARC.Record.Missing"] = "Publish a DMARC record",
        ["DMARC.Report.ExternalUnauthorized"] = "Authorize the external DMARC report address",
        ["DKIM.Key.Weak"] = "Replace the weak DKIM key",
        ["MTASTS.Record.Missing"] = "Publish an MTA-STS policy",
        ["MX.Missing"] = "Publish an MX record, or a null MX",
        ["TLS.LegacyOffered"] = "Turn off old TLS versions",
        ["TLS.Chain.CaKeyP256"] = "Prepare for Chrome's P-256 change",
        ["HTTP.HSTS.Missing"] = "Turn on HSTS",
        ["HTTP.HSTS.TooShort"] = "Raise the HSTS max-age",
        ["HTTP.CSP.UnsafeDirectives"] = "Tighten the Content-Security-Policy",
        ["DANE.NoRecords"] = "Consider publishing DANE records",
        ["TYPOSQUAT.Variant.Active"] = "Review look-alike domains",
        ["NS.CHAOS.Version.Exposed"] = "Hide the name server version",
        ["NS.CHAOS.Hostname.Exposed"] = "Hide the name server host name",
        ["SOA.Serial.NonStandard"] = "Use a date-based SOA serial",
        ["DNS.TTL.TooShort"] = "Raise short DNS TTLs",
        ["DNS.TTL.TooShortForDNSSEC"] = "Raise short DNS TTLs"
    };

    private static string? ActionTitle(CheckAssessment check) =>
        TopActionFinding(check)?.Code is { } code
            && ActionTitles.TryGetValue(code, out string? title) ? title : null;

    // The finding names the server, which would list the same action once per domain; the port is enough here.
    private static string? LegacyTlsMessage(CheckAssessment check) =>
        TopActionFinding(check) is { Code: "TLS.LegacyOffered" } finding ? ServerAndPort.Replace(finding.Message, " on port $1") : null;

    private static readonly Regex ServerAndPort = new(@" on \S+:(\d+)$", RegexOptions.CultureInvariant);

    private static CheckFinding? TopActionFinding(CheckAssessment check) =>
        check.Findings.FirstOrDefault(static f => f.Severity != AssessmentSeverity.Info && !f.IsEvidenceGap);

    /// <summary>True for a warning that only concerns hygiene or that a provider decides: worth doing, but not first.</summary>
    public static bool CanWait(CheckAssessment check) =>
        check.Outcome == CheckOutcome.Warning
            && (DomainAssessmentCatalog.SecurityPriority(check) >= 2 || DomainAssessmentCatalog.OnlyFindingsThatCanWait(check));

    /// <summary>The report in one short line: whether spoofed mail is stopped and how much there is to fix.</summary>
    public static string ReportHeadline(DomainAssessmentReport report) {
        if (report.Domains.Count == 0) {
            return "No domains were assessed";
        }
        if (report.Domains.Count > 1) {
            int open = report.Domains.Count(static d => d.Checks.Any(static c => NeedsAttention(c) && !CanWait(c)));
            return open == 0 ? $"{Plural(report.Domains.Count, "domain")}, nothing urgent to fix"
                : $"{open.ToString(CultureInfo.InvariantCulture)} of {Plural(report.Domains.Count, "domain")} {(open == 1 ? "needs" : "need")} attention";
        }
        DomainAssessment domain = report.Domains[0];
        if (domain.NotFound) {
            return "This domain does not exist in DNS";
        }
        List<CheckAssessment> attention = domain.Checks.Where(NeedsAttention).ToList();
        int fix = attention.Count(static c => !CanWait(c));
        string work = fix > 0 ? Plural(fix, "thing") + " to fix"
            : attention.Count > 0 ? "only small improvements left"
            : domain.Checks.Any(static c => c.Outcome == CheckOutcome.Incomplete) ? "no problems found in the checks that finished"
            : "nothing to fix";
        CheckAssessment? dmarc = domain.Checks.FirstOrDefault(static c => c.Key == "dmarc");
        string? policy = dmarc == null || dmarc.Outcome is CheckOutcome.Error or CheckOutcome.Incomplete ? null : Metric(dmarc, "Policy")?.ToLowerInvariant();
        string? spoofing = policy is "reject" or "quarantine" ? "Protected against spoofed mail"
            : dmarc == null || dmarc.Outcome == CheckOutcome.Incomplete ? null : "Spoofed mail is not stopped";
        return spoofing == null ? Capitalize(work) : spoofing + ", " + work;
    }

    /// <summary>The names of checks in one line, shortened to the first three.</summary>
    public static string CheckNames(IEnumerable<CheckAssessment> checks) =>
        ShortList(checks.Select(static c => c.Title).Distinct(StringComparer.Ordinal).ToArray(), 3);
}
