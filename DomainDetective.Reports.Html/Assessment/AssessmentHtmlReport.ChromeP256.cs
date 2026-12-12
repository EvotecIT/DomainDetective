using System.Globalization;
using System.Linq;
using DomainDetective.Reports;
using HtmlForgeX;

namespace DomainDetective.Reports.Html;

public static partial class AssessmentHtmlReport {
    /// <summary>
    /// Answers the Chrome P-256 question across every domain at once: how many websites are served through a P-256 CA
    /// key and which CA certificate causes it, with the unaffected ones counted rather than listed.
    /// </summary>
    private static void RenderChromeP256(AppPage page, DomainAssessmentReport report, ChromeP256Summary p256, CheckIds ids) {
        page.Section("P-256 CA keys", section => {
            section.Headline(p256.Headline, headline => headline.Summary = ChromeP256Exposure.Impact);
            section.KpiStrip(kpis => {
                kpis.Kpi("Served through a P-256 CA key", N(p256.Affected), kpi => kpi.Tone = p256.Affected > 0 ? Tone.Danger : Tone.Success);
                kpis.Kpi("Not affected", N(p256.NotAffected), kpi => kpi.Tone = p256.NotAffected > 0 ? Tone.Success : Tone.Muted);
                if (p256.NotPublic > 0) kpis.Kpi("Chain does not end in a public root", N(p256.NotPublic), kpi => kpi.Tone = Tone.Muted);
                if (p256.NotEvaluated > 0) kpis.Kpi("No complete chain observed", N(p256.NotEvaluated), kpi => kpi.Tone = Tone.Muted);
            });
            if (p256.Groups.Count == 0) return;
            // What to do is the same for every CA, so it is said once.
            section.Text(ChromeP256Exposure.OwnerAction);
            var rows = p256.Groups.SelectMany(static g => g.Domains.Select(domain => (Group: g, Domain: domain))).ToList();
            section.Table(rows, table => {
                table.Label = "Websites served through a P-256 CA key";
                table.Column("Domain", static row => row.Domain, c => c.CellTarget = row => DomainLink(report, ids, row.Domain));
                table.Column("CA certificate", static row => row.Group.Name);
                table.Column("Role", static row => row.Group.Role);
                table.Column("Key", static row => row.Group.Key);
                table.Column("CA expires", static row => row.Group.NotAfterUtc.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture));
                table.Column("SHA-1", static row => row.Group.Thumbprint);
            });
        });
    }
}
