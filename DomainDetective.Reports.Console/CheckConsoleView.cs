using System;
using System.Collections.Generic;
using System.Linq;
using ConsoleMonster.Layout;
using ConsoleMonster.Styling;
using ConsoleMonster.Text;
using ConsoleMonster.Widgets;

namespace DomainDetective.Reports.Console;

/// <summary>
/// Draws checks with everything known about them: the verdict, what to do about it and the evidence. Order and wording come
/// from the assessment, so they match the other report formats.
/// </summary>
public static class CheckConsoleView {
    // A check of an address or of several targets has no domain to name.
    private const string NoDomain = "-";

    /// <summary>Draws the result of one check.</summary>
    /// <param name="view">Result of a check, such as <see cref="DomainDetective.Views.NtpInfo"/>.</param>
    /// <param name="title">Heading to use instead of the subject of the check.</param>
    /// <returns>The view, or <c>null</c> when the object is not the result of a check.</returns>
    public static IWidget? Build(object view, string? title = null) {
        if (view == null) throw new ArgumentNullException(nameof(view));
        DomainAssessment? domain = DomainAssessmentBuilder.Build(new[] { view }, new DomainAssessmentOptions { NameWithoutDomain = NoDomain }).Domains.FirstOrDefault();
        if (domain == null || domain.Checks.Count == 0) {
            return null;
        }
        var page = new Rows { Gap = 1 };
        foreach (CheckAssessment check in domain.Checks) {
            string? name = title ?? (domain.Domain == NoDomain ? null : domain.Domain);
            page.Add(name == null ? new HeaderBar(check.Title) : new HeaderBar(name) { Subtitle = check.Title });
            page.Add(new Panel(Body(check), Markup.Escape(check.Title)) { HeaderRight = Score(check) });
        }
        return page;
    }

    /// <summary>Draws every check of an assessment with its evidence, problems first within each area.</summary>
    public static IWidget Details(DomainAssessmentReport report) {
        if (report == null) throw new ArgumentNullException(nameof(report));
        var page = new Rows { Gap = 1 };
        foreach (DomainAssessment domain in report.Domains) {
            foreach (CheckAssessment check in Ordered(domain)) {
                page.Add(new Panel(Body(check), $"{Markup.Escape(check.Title)} [muted]for {Markup.Escape(domain.Domain)}[/]") { HeaderRight = Score(check) });
            }
        }
        return page;
    }

    internal static IEnumerable<CheckAssessment> Ordered(DomainAssessment domain) => domain.Checks.OrderBy(static check => check.Area)
        .ThenBy(static check => check.Outcome switch { CheckOutcome.Error => 0, CheckOutcome.Warning => 1, CheckOutcome.Incomplete => 2, _ => 3 });

    internal static string? Score(CheckAssessment check) => check.Scored && check.Score is int score ? $"[muted]{score}/100[/]" : null;

    /// <summary>The description, verdict, figures, advice and evidence of a check.</summary>
    internal static Rows Body(CheckAssessment check) {
        var body = new Rows { Gap = 1 };
        if (!string.IsNullOrWhiteSpace(check.Description)) {
            body.Add(TextBlock.Plain(check.Description!, ThemeToken.Muted));
        }
        body.Add(ViewParts.Finding(AssessmentConsoleReport.Status(check.Outcome), check.Summary ?? check.Title, string.Empty,
            string.Join("\n", check.Findings.Select(static finding => finding.Message))));
        if (check.Metrics.Count > 0) {
            var metrics = new KeyValueList();
            foreach (CheckMetric metric in check.Metrics) {
                metrics.Add(metric.Label, metric.Value, metric.State switch {
                    MetricState.Good => StatusKind.Pass, MetricState.Warning => StatusKind.Warn, MetricState.Error => StatusKind.Fail, _ => null
                });
            }
            body.Add(metrics);
        }
        foreach (CheckGuidance action in check.Recommendations) {
            var advice = new Rows { Gap = 1 };
            foreach ((string? label, string? text) in new[] { (null, action.How), ("Why", action.Why), ("Effort", action.Effort) }) {
                if (!string.IsNullOrWhiteSpace(text)) {
                    advice.Add(TextBlock.FromMarkup($"{(label == null ? string.Empty : $"[muted]{label}:[/] ")}{Markup.Escape(text!)}"));
                }
            }
            body.Add(new Panel(advice, Markup.Escape(action.Title)) { BorderRole = ThemeToken.Accent });
        }
        if (check.Highlights.Count > 0) {
            body.Add(TextBlock.Plain(string.Join("\n", check.Highlights)));
        }
        if (check.Facts.Count > 0) {
            var facts = new KeyValueList();
            foreach (CheckFact fact in check.Facts) {
                facts.Value(fact.Label, fact.Value);
            }
            body.Add(facts);
        }
        foreach (CheckEvidence evidence in check.Evidence) {
            var shown = new Rows(TextBlock.Plain(evidence.Title, ThemeToken.Muted));
            if (evidence.Kind == CheckEvidenceKind.Table) {
                var table = new Table();
                foreach (string column in evidence.Columns) {
                    table.Column(column);
                }
                foreach (List<string> row in evidence.Rows) {
                    table.PlainRow(row.ToArray());
                }
                shown.Add(table);
            } else {
                shown.Add(TextBlock.Plain(evidence.Kind == CheckEvidenceKind.List ? string.Join("\n", evidence.Items) : evidence.Text ?? string.Empty));
            }
            ViewParts.AddMore(shown, evidence.Omitted);
            body.Add(shown);
        }
        return body;
    }
}
