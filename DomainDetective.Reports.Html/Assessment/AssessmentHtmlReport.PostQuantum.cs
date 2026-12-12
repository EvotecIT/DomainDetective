using System.Linq;
using DomainDetective.Reports;
using HtmlForgeX;

namespace DomainDetective.Reports.Html;

public static partial class AssessmentHtmlReport {
    /// <summary>
    /// Post-quantum readiness across every website at once: how many negotiate X25519MLKEM768, how many still accept
    /// TLS 1.2 or older, and which fail a ClientHello that offers the hybrid group. Information, not a score.
    /// </summary>
    private static void RenderPostQuantum(AppPage page, DomainAssessmentReport report, PostQuantumReadinessSummary pq, CheckIds ids) {
        page.Section("Post-quantum readiness", section => {
            section.Headline(pq.Headline, headline => headline.Summary =
                "Readiness information: a classical key exchange is not a failure today, and publicly trusted certificate keys are all classical.");
            section.KpiStrip(kpis => {
                kpis.Kpi("Post-quantum key exchange", N(pq.Supported.Count), kpi => kpi.Tone = pq.Supported.Count > 0 ? Tone.Success : Tone.Muted);
                kpis.Kpi("Classical key exchange only", N(pq.NotSupported.Count));
                if (pq.HybridHelloRejected.Count > 0) kpis.Kpi("Fail a ClientHello offering X25519MLKEM768", N(pq.HybridHelloRejected.Count), kpi => kpi.Tone = Tone.Warning);
                kpis.Kpi("Still accept TLS 1.2 or older", N(pq.Tls12OrOlderOffered));
                if (pq.Unknown > 0) kpis.Kpi("Did not answer", N(pq.Unknown), kpi => kpi.Tone = Tone.Muted);
            });
            if (pq.HybridHelloRejected.Count > 0) {
                section.Text("Fails a ClientHello offering X25519MLKEM768: a classical ClientHello succeeds, but browsers that offer the hybrid group by default may fail to connect.",
                    text => text.Tone = Tone.Warning);
            }
            var rows = pq.HybridHelloRejected.Select(static domain => (Domain: domain, Result: "Fails a ClientHello offering X25519MLKEM768", Tone: Tone.Warning))
                .Concat(pq.NotSupported.Select(static item => (item.Domain, Result: "Classical key exchange: " + item.Reason, Tone: Tone.None)))
                .ToList();
            if (rows.Count == 0) return;
            section.Table(rows, table => {
                table.Label = "Websites without post-quantum key exchange";
                table.Column("Domain", static row => row.Domain, c => c.CellTarget = row => DomainLink(report, ids, row.Domain));
                table.Column("Result", static row => row.Result, c => c.CellTone = static row => row.Tone);
            });
        });
    }
}
