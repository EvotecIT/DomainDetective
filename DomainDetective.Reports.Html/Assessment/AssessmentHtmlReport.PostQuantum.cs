using System.Collections.Generic;
using System.Linq;
using DomainDetective.Reports;
using HtmlForgeX;
using Severity = HtmlForgeX.AssessmentSeverity;

namespace DomainDetective.Reports.Html;

public static partial class AssessmentHtmlReport {
    /// <summary>
    /// Post-quantum readiness across every website at once: how many negotiate X25519MLKEM768, how many still accept
    /// TLS 1.2 or older, and which fail a ClientHello that offers the hybrid group. Information, not a score.
    /// </summary>
    private static void RenderPostQuantum(AssessmentReportSection section, DomainAssessmentReport report, PostQuantumReadinessSummary pq, CheckIds ids) {
        section.ReportPanel(panel => {
            panel.Title(pq.Headline)
                .Subtitle("Readiness information: a classical key exchange is not a failure today, and publicly trusted certificate keys are all classical.")
                .Settings(s => s.Flush());
            panel.AssessmentStats(stats => {
                stats.Stat(N(pq.Supported.Count), "Post-quantum key exchange", pq.Supported.Count > 0 ? Severity.Good : Severity.Skipped);
                stats.Stat(N(pq.NotSupported.Count), "Classical key exchange only", Severity.Skipped);
                if (pq.HybridHelloRejected.Count > 0) stats.Stat(N(pq.HybridHelloRejected.Count), "Fail a ClientHello offering X25519MLKEM768", Severity.Elevated);
                stats.Stat(N(pq.Tls12OrOlderOffered), "Still accept TLS 1.2 or older", Severity.Skipped);
                if (pq.Unknown > 0) stats.Stat(N(pq.Unknown), "Did not answer", Severity.Skipped);
            });
            if (pq.HybridHelloRejected.Count == 0 && pq.NotSupported.Count == 0) return;
            panel.AssessmentFindings(list => {
                if (pq.HybridHelloRejected.Count > 0) {
                    list.Finding("Fails a ClientHello offering X25519MLKEM768", Severity.Elevated, finding => {
                        finding.Message("A classical ClientHello succeeds. Browsers that offer the hybrid group by default may fail to connect.")
                            .SeverityLabel(Domains(pq.HybridHelloRejected.Count));
                        Scope(finding, report, ids, pq.HybridHelloRejected);
                    });
                }
                foreach (var reason in pq.NotSupported.GroupBy(static item => item.Reason)) {
                    var domains = reason.Select(static item => item.Domain).ToList();
                    list.Finding($"Classical key exchange: {reason.Key}", Severity.Informational, finding => {
                        finding.SeverityLabel(Domains(domains.Count));
                        Scope(finding, report, ids, domains);
                    });
                }
            });
        });
    }

    private static string Domains(int count) => count == 1 ? "1 domain" : N(count) + " domains";

    private static void Scope(AssessmentFinding finding, DomainAssessmentReport report, CheckIds ids, IEnumerable<string> domains) {
        foreach (string domain in domains) {
            DomainAssessment? target = report.Domains.FirstOrDefault(d => string.Equals(d.Domain, domain, System.StringComparison.OrdinalIgnoreCase));
            finding.Scope(domain, null, target == null ? null : ids.Domain(target));
        }
    }
}
