using System.Globalization;
using System.Linq;
using DomainDetective.Reports;
using HtmlForgeX;
using Severity = HtmlForgeX.AssessmentSeverity;

namespace DomainDetective.Reports.Html;

public static partial class AssessmentHtmlReport {
    /// <summary>
    /// Answers the Chrome P-256 question across every domain at once: how many websites are served through a P-256 CA
    /// key, grouped by the CA certificate that causes it, with the unaffected ones counted rather than listed.
    /// </summary>
    private static void RenderChromeP256(AssessmentReportSection section, DomainAssessmentReport report, ChromeP256Summary p256, CheckIds ids) {
        section.ReportPanel(panel => {
            panel.Title(p256.Headline).Subtitle(ChromeP256Exposure.Impact).Settings(s => s.Flush());
            panel.AssessmentStats(stats => {
                stats.Stat(N(p256.Affected), "Served through a P-256 CA key", p256.Affected > 0 ? Severity.High : Severity.Good);
                stats.Stat(N(p256.NotAffected), "Not affected", p256.NotAffected > 0 ? Severity.Good : Severity.Skipped);
                if (p256.NotPublic > 0) stats.Stat(N(p256.NotPublic), "Chain does not end in a public root", Severity.Skipped);
                if (p256.NotEvaluated > 0) stats.Stat(N(p256.NotEvaluated), "No complete chain observed", Severity.Skipped);
            });
            if (p256.Groups.Count == 0) return;
            // Each card reads name, then facts, then the domains; what to do is the same for every CA, so it is said once.
            panel.AssessmentFindings(list => {
                foreach (ChromeP256CaGroup group in p256.Groups) {
                    list.Finding(group.Name, Severity.High, finding => {
                        finding.Message($"{group.Role} · {group.Key} · SHA-1 {group.Thumbprint} · expires {group.NotAfterUtc.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture)}")
                            .SeverityLabel(group.Domains.Count == 1 ? "1 domain" : group.Domains.Count.ToString(CultureInfo.InvariantCulture) + " domains");
                        foreach (string domain in group.Domains) {
                            DomainAssessment? target = report.Domains.FirstOrDefault(d => string.Equals(d.Domain, domain, System.StringComparison.OrdinalIgnoreCase));
                            finding.Scope(domain, null, target == null ? null : ids.Domain(target));
                        }
                    });
                }
            });
        });
        if (p256.Groups.Count == 0) return;
        section.ReportPanel(panel => panel
            .Title("What to do").TitleIcon(TablerIconType.Bulb).Settings(s => s.Muted())
            .Text(ChromeP256Exposure.OwnerAction));
    }

    private static string N(int value) => value.ToString("N0", CultureInfo.InvariantCulture);
}
