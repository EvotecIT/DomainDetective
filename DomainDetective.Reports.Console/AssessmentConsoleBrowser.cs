using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using ConsoleMonster.Interactive;
using ConsoleMonster.Layout;
using ConsoleMonster.Styling;
using ConsoleMonster.Text;
using ConsoleMonster.Widgets;

namespace DomainDetective.Reports.Console;

/// <summary>Opens an assessment to look around in: the checks on one side, everything about the selected one on the other.</summary>
public static class AssessmentConsoleBrowser {
    /// <summary>True when a person can use the browser: neither input nor output is redirected.</summary>
    public static bool IsAvailable => !System.Console.IsInputRedirected && !System.Console.IsOutputRedirected;

    /// <summary>Runs the browser until it is closed.</summary>
    /// <param name="report">Assessment to browse.</param>
    /// <param name="interactive">Input and output settings; the terminal when left out.</param>
    /// <param name="cancellationToken">Closes the browser.</param>
    public static void Run(DomainAssessmentReport report, InteractiveOptions? interactive = null, CancellationToken cancellationToken = default) {
        if (report == null) throw new ArgumentNullException(nameof(report));
        var entries = report.Domains.SelectMany(static domain => domain.Checks.Select(check => (Domain: domain, Check: check)))
            .OrderBy(entry => report.Domains.IndexOf(entry.Domain)).ThenBy(static entry => entry.Check.Area).ThenBy(static entry => Order(entry.Check.Outcome)).ToList();
        if (entries.Count == 0) {
            return;
        }
        bool several = report.Domains.Count > 1;
        var checks = new Select("Check", entries.Select((entry, index) => new Choice(index, entry.Check.Title) {
            Group = several ? $"{entry.Domain.Domain}, {AssessmentReportWording.AreaLabel(entry.Check.Area)}" : AssessmentReportWording.AreaLabel(entry.Check.Area),
            Badge = RichText.FromMarkup(Badge(entry.Check.Outcome))
        })) { Label = "Checks", PageSize = 20, LinkKey = "Row" };

        // Kept once drawn, so each check remembers how far it was scrolled.
        var details = new Dictionary<int, IWidget>();
        IWidget DetailAt(int index) => details.TryGetValue(index, out IWidget? drawn) ? drawn : details[index] = Detail(entries[index].Check);

        DomainAssessment first = report.Domains[0];
        IWidget layout = new Rows()
            .Add(new HeaderBar(several ? report.Title : first.Domain) {
                Subtitle = AssessmentReportWording.Plural(entries.Count, "check"),
                Detail = several || first.Score is not int score ? null : $"score {score}, grade {first.Grade}"
            }, LayoutSize.Fixed(1))
            .Add(new Padding(new Columns { Gap = 1 }
                .Add(checks, LayoutSize.Fixed(40))
                .Add(new AppBinding(state => DetailAt(Math.Max(0, Math.Min(entries.Count - 1, state.Get("Row", 0))))), LayoutSize.Fraction()), 0, 1, 0, 0), LayoutSize.Fraction());
        ConsoleApp.Run(layout, options: new ConsoleAppOptions { Interactive = interactive, MinimumWidth = 50, MinimumHeight = 16, ReflowBelow = 80 }, cancellationToken: cancellationToken);
    }

    private static int Order(CheckOutcome outcome) => outcome switch { CheckOutcome.Error => 0, CheckOutcome.Warning => 1, CheckOutcome.Incomplete => 2, _ => 3 };

    private static string Badge(CheckOutcome outcome) => outcome switch {
        CheckOutcome.Error => "[fail]problem[/]",
        CheckOutcome.Warning => "[warn]warning[/]",
        CheckOutcome.Info => "[info]info[/]",
        CheckOutcome.Pass => "[pass]ok[/]",
        _ => "[muted]unknown[/]"
    };

    /// <summary>Everything the assessment holds about one check.</summary>
    internal static IWidget Detail(CheckAssessment check) {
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
        return new Panel(new ScrollView(body), Markup.Escape(check.Title)) { HeaderRight = check.Score is int score ? $"[muted]{score}/100[/]" : null };
    }
}
