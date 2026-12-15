using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using DomainDetective.Reports;
using static DomainDetective.Reports.AssessmentReportWording;
using HtmlForgeX;

namespace DomainDetective.Reports.Html;

public static partial class AssessmentHtmlReport {
    private static void RenderDomain(AppPage page, DomainAssessment domain, CheckIds ids, AssessmentHtmlOptions options, DateTimeOffset generatedAt) {
        page.Eyebrow = "Domain";
        // Stable marker for scripts and tests that locate a domain in the report.
        page.Add(new DomainMarker(domain.Domain));
        page.Headline(DomainIntro(domain));

        // The risk profile already shows the configuration grade next to the risk.
        if (domain.RiskProfile == null) RenderDomainScore(page, domain);
        RenderRiskProfile(page, domain, ids);
        RenderDomainProfile(page, domain, ids, generatedAt);

        // Checks grouped by chapter (Sender authentication, Transport security, ...) in the catalog's order, each with
        // its score and how many checks need attention.
        var chapters = domain.Checks
            .GroupBy(static c => DomainAssessmentCatalog.ChapterFor(c.Check, c.Area))
            .OrderBy(static g => ChapterIndex(g.Key))
            .ToList();
        if (chapters.Count == 0) return;
        page.Section("Checks", section => section.Tabs(tabs => {
            tabs.Id = ids.Domain(domain) + "-checks";
            foreach (var chapter in chapters) {
                tabs.Tab(chapter.Key.Title, tab => {
                    int attention = chapter.Count(NeedsAttention);
                    if (attention > 0) {
                        tab.Badge = N(attention);
                        tab.BadgeTone = chapter.Any(static c => c.Outcome == CheckOutcome.Error) ? Tone.Danger : Tone.Warning;
                    }
                    int? score = DomainAssessmentCatalog.CombinedScore(chapter);
                    tab.Text(JoinText(AreaLabel(chapter.Key.Area), score.HasValue ? "score " + N(score.Value) : null, Plural(chapter.Count(), "check"))!, Quiet);
                    tab.Accordion(list => {
                        list.Label = chapter.Key.Title;
                        // What needs work comes first; the order within an outcome stays the catalog's.
                        foreach (CheckAssessment check in chapter.OrderBy(static c => c.Outcome == CheckOutcome.Error ? 0 : c.Outcome == CheckOutcome.Warning ? 1 : 2)) {
                            list.Tab(check.Title, row => {
                                row.Id = ids.Check(domain, check);
                                row.Badge = OutcomeLabel(check.Outcome);
                                row.BadgeTone = OutcomeTone(check.Outcome);
                                RenderCheck(row, domain, check, options);
                            });
                        }
                    });
                });
            }
        }));
    }

    private static void RenderDomainScore(AppPage page, DomainAssessment domain) {
        int errors = domain.ErrorChecks;
        int warnings = domain.Checks.Count(static c => c.Outcome == CheckOutcome.Warning);
        int incomplete = domain.Checks.Count(static c => !c.EvidenceComplete);
        int passed = domain.Checks.Count(static c => c.Outcome == CheckOutcome.Pass);
        page.KpiStrip(kpis => {
            kpis.Kpi("Grade", domain.Score.HasValue ? domain.Grade + " · " + N(domain.Score.Value) : "Not graded", kpi => {
                kpi.Lead = true;
                kpi.Tone = ScoreTone(domain.Score);
                if (domain.Score.HasValue && domain.Coverage is < 0.995) kpi.Detail = "from " + CoveragePercent(domain.Coverage) + " of the scored check weight";
            });
            void Count(string label, int count, Tone tone, string view) => kpis.Kpi(label, N(count), kpi => {
                if (count == 0) return;
                kpi.Tone = tone;
                kpi.Target = DatasetView.ViewTarget(ChecksExplorer, view, t => t.Filter("domain", FilterOperator.Equal, domain.Domain));
            });
            Count("Checks with errors", errors, Tone.Danger, "error");
            Count("Checks with warnings", warnings, Tone.Warning, "warning");
            Count("Couldn't check", incomplete, Tone.Muted, "gaps");
            Count("Passed", passed, Tone.Success, "passed");
        });
    }

    private static int ChapterIndex(AssessmentChapter chapter) {
        for (int i = 0; i < DomainAssessmentCatalog.Chapters.Count; i++) {
            if (ReferenceEquals(DomainAssessmentCatalog.Chapters[i], chapter)) return i;
        }
        return int.MaxValue;
    }

    private static void RenderCheck(Tab row, DomainAssessment domain, CheckAssessment check, AssessmentHtmlOptions options) {
        string? note = JoinText(check.LongTitle, check.Scored && check.Score.HasValue ? "score " + N(check.Score.Value) : null, check.EvidenceComplete ? null : "Incomplete evidence");
        if (note != null) row.Text(note, Quiet);
        string? lead = check.Summary ?? check.Description;
        if (!string.IsNullOrWhiteSpace(lead)) row.Text(lead!);
        if (check.Metrics.Count > 0) {
            row.KpiStrip(kpis => {
                foreach (CheckMetric metric in check.Metrics) kpis.Kpi(MetricCaption(metric), metric.Value, kpi => kpi.Tone = MetricTone(metric.State));
            });
        }

        List<CheckFinding> findings = check.Findings
            .Where(f => options.ShowInfoFindings || f.Severity != AssessmentSeverity.Info)
            .ToList();
        List<string> positives = check.Positives.Where(positive => check.EvidenceComplete && (options.ShowInfoFindings
            || !check.Findings.Any(finding => finding.Severity == AssessmentSeverity.Info && string.Equals(finding.Message, positive, StringComparison.Ordinal))))
            .ToList();
        if (findings.Count > 0 || positives.Count > 0) {
            row.Section("Findings", section => section.StatusList(list => {
                foreach (CheckFinding finding in findings) {
                    list.Status(finding.Message, FindingLabel(finding), status => {
                        status.Tone = FindingTone(finding);
                        status.Detail = JoinText(Where(finding, domain), finding.Code);
                    });
                }
                foreach (string positive in positives) list.Status(positive, OutcomeLabel(CheckOutcome.Pass), status => status.Tone = Tone.Success);
            }));
        }

        RenderGuidance(row, check);
        RenderEvidence(row, check);
    }

    /// <summary>Writes a hidden element that names the domain a page shows.</summary>
    private sealed class DomainMarker : IComponent {
        private readonly string _domain;

        internal DomainMarker(string domain) => _domain = domain;

        public void Render(RenderContext context, HtmlWriter html) =>
            html.Element("span", null, e => e.Data("dd-domain", _domain).Flag("hidden", true));
    }

    /// <summary>
    /// Element ids for domains and checks, unique across the report: <c>example.com</c> with an MX check and a domain
    /// named <c>example.com.mx</c> would otherwise both produce <c>domain-example-com-mx</c>.
    /// </summary>
    private sealed class CheckIds {
        private readonly Dictionary<DomainAssessment, string> _domains = new();
        private readonly Dictionary<CheckAssessment, string> _checks = new();

        public CheckIds(DomainAssessmentReport report) {
            var used = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { "summary", "explore", "about", "domains" };
            string Claim(string baseId) {
                string id = baseId;
                for (int i = 2; !used.Add(id); i++) id = baseId + "-" + i.ToString(CultureInfo.InvariantCulture);
                return id;
            }
            foreach (DomainAssessment domain in report.Domains) _domains[domain] = Claim("domain-" + Slug(domain.Domain));
            foreach (DomainAssessment domain in report.Domains) {
                foreach (CheckAssessment check in domain.Checks) _checks[check] = Claim(_domains[domain] + "-" + Slug(check.Key));
            }
        }

        public string Domain(DomainAssessment domain) => _domains[domain];

        public string Check(DomainAssessment domain, CheckAssessment check) => _checks[check];

        private static string Slug(string value) {
            var chars = value.ToLowerInvariant().Select(static c => char.IsLetterOrDigit(c) && c < 128 ? c : '-').ToArray();
            string slug = new string(chars).Trim('-');
            while (slug.Contains("--")) slug = slug.Replace("--", "-");
            return slug.Length == 0 ? "x" : slug;
        }
    }
}
