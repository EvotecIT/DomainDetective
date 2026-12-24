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
        var entries = report.Domains.SelectMany(static domain => CheckConsoleView.Ordered(domain).Select(check => (Domain: domain, Check: check))).ToList();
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

    private static string Badge(CheckOutcome outcome) => outcome switch {
        CheckOutcome.Error => "[fail]problem[/]",
        CheckOutcome.Warning => "[warn]warning[/]",
        CheckOutcome.Info => "[info]info[/]",
        CheckOutcome.Pass => "[pass]ok[/]",
        _ => "[muted]unknown[/]"
    };

    /// <summary>Everything the assessment holds about one check.</summary>
    internal static IWidget Detail(CheckAssessment check) =>
        new Panel(new ScrollView(CheckConsoleView.Body(check)), Markup.Escape(check.Title)) { HeaderRight = CheckConsoleView.Score(check) };
}
