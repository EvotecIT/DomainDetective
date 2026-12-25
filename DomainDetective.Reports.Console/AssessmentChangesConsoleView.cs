using System;
using System.Linq;
using ConsoleMonster.Layout;
using ConsoleMonster.Styling;
using ConsoleMonster.Text;
using ConsoleMonster.Widgets;

namespace DomainDetective.Reports.Console;

/// <summary>Draws what changed between two assessments in the terminal, with the changes that matter most first.</summary>
public static class AssessmentChangesConsoleView {
    private const int DetailsListed = 5;

    /// <summary>Builds the view.</summary>
    /// <param name="changes">Result of <see cref="AssessmentComparer.Compare"/>.</param>
    public static IWidget Build(AssessmentChanges changes) {
        if (changes == null) { throw new ArgumentNullException(nameof(changes)); }
        int worse = changes.Changes.Count(static change => change.Direction == ChangeDirection.Worse);
        int better = changes.Changes.Count(static change => change.Direction == ChangeDirection.Better);
        int unknown = changes.Changes.Count(static change => change.Direction == ChangeDirection.Unknown);

        var page = new Rows { Gap = 1 };
        page.Add(new HeaderBar(changes.Domains.Count == 1 ? changes.Domains[0].Domain : "What changed") {
            Subtitle = changes.Domains.Count == 1 ? "what changed" : ViewParts.Plural(changes.Domains.Count, "domain"),
            Detail = $"{ViewParts.Time(changes.PreviousGeneratedAtUtc)} → {ViewParts.Time(changes.CurrentGeneratedAtUtc)}"
        });

        var overall = new Rows { Gap = 1 };
        overall.Add(ViewParts.Figure(ViewParts.Number(changes.Changes.Count), worse > 0 ? StatusKind.Fail : unknown > 0 ? StatusKind.Warn : StatusKind.Pass));
        overall.Add(TextBlock.Plain(AssessmentReportWording.ChangesVerdict(changes)));
        overall.Add(ViewParts.Counts(("Worse", worse, ThemeToken.Fail), ("Better", better, ThemeToken.Pass), ("Not known", unknown, ThemeToken.Warn),
            ("Different", changes.Changes.Count - worse - better - unknown, ThemeToken.Info)));
        foreach (DomainScoreChange domain in changes.Domains.Where(static domain => domain.PreviousScore != domain.CurrentScore)) {
            overall.Add(TextBlock.Plain($"{domain.Domain}: score {domain.PreviousScore?.ToString() ?? "-"} → {domain.CurrentScore?.ToString() ?? "-"}"));
        }

        var list = new Rows { Gap = 1 };
        foreach (CheckChange change in changes.Changes) {
            string title = changes.Domains.Count == 1 ? change.Title : $"{change.Title} on {change.Domain}";
            string text = change.Details.Count == 0 ? change.Summary
                : string.Join("\n", change.Details.Take(DetailsListed).Select(AssessmentComparer.Describe))
                    + (change.Details.Count > DetailsListed ? $"\nand {change.Details.Count - DetailsListed} more" : string.Empty);
            list.Add(ViewParts.Finding(Status(change), title, AssessmentReportWording.ChangeLabel(change), text));
        }
        if (changes.Changes.Count == 0) {
            list.Add(TextBlock.Plain("None", ThemeToken.Muted));
        }
        page.Add(ViewParts.Pair(new Panel(overall, "Overall"), new Panel(list, "Changes"), 40));

        string[] notes = AssessmentReportWording.ChangesNotCompared(changes).ToArray();
        if (notes.Length > 0) {
            page.Add(new Panel(TextBlock.Plain(string.Join("\n", notes)), "Not compared"));
        }
        return page;
    }

    private static StatusKind Status(CheckChange change) => change.Direction switch {
        ChangeDirection.Worse => change.Importance == ChangeImportance.High ? StatusKind.Fail : StatusKind.Warn,
        ChangeDirection.Better => StatusKind.Pass,
        ChangeDirection.Unknown => StatusKind.Skip,
        _ => StatusKind.Info
    };
}
