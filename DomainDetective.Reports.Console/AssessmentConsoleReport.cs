using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using ConsoleMonster.Layout;
using ConsoleMonster.Styling;
using ConsoleMonster.Text;
using ConsoleMonster.Widgets;

namespace DomainDetective.Reports.Console;

/// <summary>Settings for an assessment in the terminal.</summary>
public sealed class AssessmentConsoleOptions {
    /// <summary>Maximum priority actions listed for each domain. Defaults to five; every check is still listed by area.</summary>
    public int FixFirstCount { get; set; } = 5;
}

/// <summary>
/// Draws an assessment in the terminal: the verdict and what to fix first, every check by area, and close-ups of SPF
/// lookups and certificate expiry when that evidence was collected.
/// </summary>
public static class AssessmentConsoleReport {
    // Below this width panels stack, so check names and values are not cut short.
    private const int SideBySide = 118;
    private const int AreasPerRow = 3;

    /// <summary>Builds the report as a widget, ready for <c>Terminal.Write</c>.</summary>
    /// <param name="report">Assessment to draw.</param>
    /// <param name="options">Report settings.</param>
    /// <returns>The report, laid out for the width it is written at.</returns>
    public static IWidget Build(DomainAssessmentReport report, AssessmentConsoleOptions? options = null) {
        if (report == null) throw new ArgumentNullException(nameof(report));
        options ??= new AssessmentConsoleOptions();
        if (options.FixFirstCount < 1) throw new ArgumentOutOfRangeException(nameof(options), "FixFirstCount must be positive.");
        var page = new Rows { Gap = 1 };
        if (report.Domains.Count != 1) {
            page.Add(new HeaderBar(report.Title) { Detail = AssessmentReportWording.FormatTime(report.GeneratedAtUtc) });
            page.Add(TextBlock.Plain(AssessmentReportWording.ReportVerdict(report)));
        }
        if (report.Domains.Count > 1) {
            page.Add(Domains(report));
        }
        foreach (DomainAssessment domain in report.Domains) {
            page.Add(Domain(domain, report.GeneratedAtUtc, options));
        }
        return page;
    }

    private static Table Domains(DomainAssessmentReport report) {
        Table table = new Table { RecordViewRows = 0 }
            .Column("Domain")
            .Column("Grade")
            .Column("Score", HorizontalAlignment.Right)
            .Column("Errors", HorizontalAlignment.Right)
            .Column("Warnings", HorizontalAlignment.Right)
            .Column("Fix first");
        foreach (DomainAssessment domain in report.Domains) {
            table.PlainRow(domain.Domain, domain.Grade, Number(domain.Score), Number(domain.ErrorChecks), Number(domain.WarningChecks),
                AssessmentReportWording.FixOrder(domain.Checks).FirstOrDefault() is { } first ? AssessmentReportWording.DoFirstTitle(first) : "-");
        }
        return table;
    }

    private static Rows Domain(DomainAssessment domain, DateTimeOffset generatedAt, AssessmentConsoleOptions options) {
        var page = new Rows { Gap = 1 };
        page.Add(new HeaderBar(domain.Domain) {
            Subtitle = AssessmentReportWording.Plural(domain.Checks.Count, "check"),
            Detail = AssessmentReportWording.FormatTime(generatedAt)
        });
        page.Add(new Columns { Gap = 1, CollapseBelow = SideBySide }
            .Add(new Panel(Overall(domain), "Overall"), LayoutSize.Fixed(40))
            .Add(new Panel(FixFirst(domain, options.FixFirstCount), "Fix first"), LayoutSize.Fraction()));

        for (int start = 0; start < domain.Areas.Count; start += AreasPerRow) {
            var row = new Columns { Gap = 1, CollapseBelow = SideBySide };
            foreach (AreaScore area in domain.Areas.Skip(start).Take(AreasPerRow)) {
                row.Add(new Panel(Area(domain, area.Area), AssessmentReportWording.AreaLabel(area.Area)) { HeaderRight = AreaCaption(area) }, LayoutSize.Fraction());
            }
            page.Add(row);
        }

        var closeUps = new Columns { Gap = 1, CollapseBelow = SideBySide };
        if (SpfLookupView.Build(domain) is { } spf) {
            closeUps.Add(new Panel(spf, "SPF lookups"), LayoutSize.Fraction());
        }
        if (CertificateExpiryView.Build(domain) is { } certificates) {
            closeUps.Add(new Panel(certificates, "Certificates, days left"), LayoutSize.Fraction());
        }
        if (closeUps.Children.Count > 0) {
            page.Add(closeUps);
        }
        return page;
    }

    private static Rows Overall(DomainAssessment domain) {
        StatusKind worst = domain.ErrorChecks > 0 ? StatusKind.Fail : domain.WarningChecks > 0 ? StatusKind.Warn
            : domain.PassedChecks > 0 ? StatusKind.Pass : StatusKind.Info;
        var overall = new Rows { Gap = 1 };
        if (domain.Score is int score) {
            Color figure = worst switch {
                StatusKind.Fail => Color.FromRgb(248, 113, 113),
                StatusKind.Warn => Color.FromRgb(251, 191, 36),
                _ => Color.FromRgb(74, 222, 128)
            };
            overall.Add(new Logo(Number(score)) { StartColor = figure, EndColor = figure });
        }
        string left = domain.Score.HasValue && domain.Coverage is < 1
            ? $" [muted]from {AssessmentReportWording.CoveragePercent(domain.Coverage)} of the scored checks[/]" : string.Empty;
        overall.Add(TextBlock.FromMarkup(domain.Score.HasValue ? $"[bold]Grade {Markup.Escape(domain.Grade)}[/]{left}" : "[muted]No score: the scored checks could not be judged.[/]"));

        var counts = new StackedBar { ShowTotal = false, ColorPassing = true, MaxLegendColumns = 1 };
        AddCount(counts, "Passed", domain.PassedChecks, ThemeToken.Pass);
        AddCount(counts, "Warnings", domain.WarningChecks, ThemeToken.Warn);
        AddCount(counts, "Errors", domain.ErrorChecks, ThemeToken.Fail);
        AddCount(counts, "Informational", domain.Checks.Count(static c => c.Outcome == CheckOutcome.Info), ThemeToken.Info);
        AddCount(counts, "Couldn't check", domain.Checks.Count(static c => c.Outcome == CheckOutcome.Incomplete), ThemeToken.Muted);
        if (counts.Segments.Count > 0) {
            overall.Add(counts);
        }
        return overall;
    }

    private static void AddCount(StackedBar bar, string label, int count, ThemeToken role) {
        if (count > 0) {
            bar.Add(label, count, role);
        }
    }

    /// <summary>What to fix, in the order and words the other report formats use.</summary>
    private static Rows FixFirst(DomainAssessment domain, int count) {
        List<CheckAssessment> actions = AssessmentReportWording.FixOrder(domain.Checks).ToList();
        var rows = new Rows { Gap = 1 };
        if (actions.Count == 0) {
            rows.Add(TextBlock.Plain(AssessmentReportWording.DomainVerdict(domain)));
            return rows;
        }
        foreach (CheckAssessment check in actions.Take(count)) {
            var text = new Rows(
                TextBlock.FromMarkup($"[bold]{Markup.Escape(AssessmentReportWording.DoFirstTitle(check))}[/] [muted]{Markup.Escape(AssessmentReportWording.DoFirstSource(check))}[/]"),
                TextBlock.Plain(AssessmentReportWording.DoFirstMessage(check)));
            if (check.Recommendations.FirstOrDefault()?.How is { Length: > 0 } how) {
                text.Add(TextBlock.Plain(how, ThemeToken.Muted));
            }
            rows.Add(new Columns { Gap = 1, CollapseBelow = 0 }
                .Add(new StatusSymbol(Status(check.Outcome)), LayoutSize.Fixed(1))
                .Add(text, LayoutSize.Fraction()));
        }
        int more = actions.Count - count;
        if (more > 0) {
            rows.Add(TextBlock.Plain($"and {Number(more)} more", ThemeToken.Muted));
        }
        return rows;
    }

    private static StatusList Area(DomainAssessment domain, AnalysisArea area) {
        var list = new StatusList("area-" + area);
        foreach (CheckAssessment check in domain.Checks.Where(c => c.Area == area)) {
            list.Add(RichText.Plain(check.Title), Status(check.Outcome), AssessmentReportWording.ControlValue(check));
        }
        return list;
    }

    private static string AreaCaption(AreaScore area) {
        if (area.Score is not int score) {
            return "[muted]not scored[/]";
        }
        string role = score >= 90 ? "pass" : score >= 60 ? "warn" : "fail";
        return $"[{role}]{Number(score)}[/][muted]/100[/]";
    }

    private static string Number(int? value) => value?.ToString(CultureInfo.InvariantCulture) ?? "-";

    internal static StatusKind Status(CheckOutcome outcome) => outcome switch {
        CheckOutcome.Pass => StatusKind.Pass,
        CheckOutcome.Info => StatusKind.Info,
        CheckOutcome.Warning => StatusKind.Warn,
        CheckOutcome.Error => StatusKind.Fail,
        _ => StatusKind.Skip
    };
}
