using System.Globalization;
using System.Linq;
using DomainDetective.Reports;
using HtmlForgeX;
using Severity = HtmlForgeX.AssessmentSeverity;

namespace DomainDetective.Reports.Html;

public static partial class AssessmentHtmlReport {
    /// <summary>
    /// Answers which certificate series across every domain are renewed by hand, grouped by issuer, with the next
    /// lifetime step and the renewals it needs; automated and unclassified series are counted rather than listed.
    /// </summary>
    private static void RenderRenewalCadence(AssessmentReportSection section, DomainAssessmentReport report, CertificateRenewalSummary renewal, CheckIds ids) {
        section.ReportPanel(panel => {
            panel.Title(renewal.Headline).Subtitle(renewal.Impact).Settings(s => s.Flush());
            panel.AssessmentStats(stats => {
                stats.Stat(N(renewal.Manual), "Renewed by hand", renewal.Manual > 0 ? Severity.Elevated : Severity.Good);
                stats.Stat(N(renewal.Automated), "Renewed automatically", renewal.Automated > 0 ? Severity.Good : Severity.Skipped);
                if (renewal.Irregular > 0) stats.Stat(N(renewal.Irregular), "Renewed irregularly", Severity.Low);
                if (renewal.InsufficientHistory > 0) stats.Stat(N(renewal.InsufficientHistory), "Not enough history yet", Severity.Skipped);
            });
            if (renewal.Manual == 0) return;
            string step = renewal.NextStep is { } next
                ? $"at least {next.MinimumRenewalsPerYear} renewals a year each from {next.EffectiveText} ({next.MaximumValidityDays}-day limit)"
                : $"at least {renewal.CurrentStep.MinimumRenewalsPerYear} renewals a year each ({renewal.CurrentStep.MaximumValidityDays}-day limit)";
            // One card per issuer: who to ask about automation, then each name with its domain, cadence and expiry.
            panel.AssessmentFindings(list => {
                foreach (CertificateRenewalGroup group in renewal.ByIssuer) {
                    list.Finding(group.Name, Severity.Elevated, finding => {
                        finding.Message(Series(group.Series.Count) + " renewed by hand · needs " + step)
                            .SeverityLabel(Series(group.Series.Count));
                        // Soonest expiry first; past the cap the rest are counted so one large issuer does not bury the others.
                        foreach (CertificateRenewalSeries series in group.Series.OrderBy(static s => s.NextExpiryUtc ?? System.DateTimeOffset.MaxValue).Take(RenewalNamesPerIssuer)) {
                            DomainAssessment? target = report.Domains.FirstOrDefault(d => string.Equals(d.Domain, series.Domain, System.StringComparison.OrdinalIgnoreCase));
                            // The name and cadence, then the expiry date muted in the same font (see DesignCss).
                            finding.Scope(series.Name + " · " + series.CadenceText, Expiry(series), target == null ? null : ids.Domain(target));
                        }
                        if (group.Series.Count > RenewalNamesPerIssuer) {
                            finding.Scope($"and {N(group.Series.Count - RenewalNamesPerIssuer)} more");
                        }
                    });
                }
            });
        });
        if (renewal.Manual == 0) {
            if (renewal.HistoryPartial) section.ReportPanel(panel => panel.Settings(s => s.Muted()).Text(PartialHistoryNote));
            return;
        }
        // The flush panel above has no padding for loose text, so the domain line and the history note go here.
        section.ReportPanel(panel => {
            panel.Title("What to do").TitleIcon(TablerIconType.Bulb).Settings(s => s.Muted()).Text(renewal.OwnerAction);
            if (renewal.ByDomain.Count > 1) {
                panel.Text("Renewed by hand per domain: " + CertificateRenewalSummary.DomainLine(renewal.ByDomain, RenewalNamesPerIssuer));
            }
            if (renewal.HistoryPartial) {
                panel.Text(PartialHistoryNote);
            }
        });
    }

    private const int RenewalNamesPerIssuer = 10;

    private const string PartialHistoryNote = "Some certificate transparency answers were capped or partial, so a few series may show fewer renewals than they had.";

    private static string? Expiry(CertificateRenewalSeries series)
        => series.NextExpiryUtc.HasValue ? "expires " + series.NextExpiryUtc.Value.UtcDateTime.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture) : null;

    private static string Series(int count) => count == 1 ? "1 series" : N(count) + " series";
}
