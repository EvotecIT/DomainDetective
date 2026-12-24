using System;
using System.Collections.Generic;
using System.Linq;
using ConsoleMonster.Layout;
using ConsoleMonster.Styling;
using ConsoleMonster.Text;
using ConsoleMonster.Widgets;
using DomainDetective.Views;

namespace DomainDetective.Reports.Console;

/// <summary>Draws a baseline comparison in the terminal: what the baseline requires and what was found instead.</summary>
public static class DesiredStateConsoleView {
    /// <summary>Builds the view.</summary>
    /// <param name="state">Baseline result for one domain.</param>
    public static IWidget Build(DesiredStateInfo state) {
        if (state == null) throw new ArgumentNullException(nameof(state));
        List<Assessment> gaps = Problems(state.DesiredAssessments);
        List<Assessment> advice = Problems(state.BestPracticeAssessments);
        int errors = gaps.Count(static gap => gap.Severity == AssessmentSeverity.Error);
        StatusKind status = errors > 0 ? StatusKind.Fail : gaps.Count > 0 || !state.Conforms ? StatusKind.Warn : StatusKind.Pass;

        var page = new Rows { Gap = 1 };
        page.Add(new HeaderBar(state.Subject ?? "Desired state") { Subtitle = "against the baseline", Detail = state.MailClassification.ToString() });

        var overall = new Rows { Gap = 1 };
        overall.Add(ViewParts.Figure(ViewParts.Number(gaps.Count), status));
        overall.Add(TextBlock.Plain(gaps.Count == 0 ? state.Conforms ? "The domain matches the baseline." : "The domain does not match the baseline."
            : gaps.Count == 1 ? "difference from the baseline" : "differences from the baseline"));
        overall.Add(ViewParts.Counts(("Errors", errors, ThemeToken.Fail), ("Warnings", gaps.Count - errors, ThemeToken.Warn), ("Advice", advice.Count, ThemeToken.Info)));
        page.Add(ViewParts.Pair(new Panel(overall, "Overall"),
            new Panel(gaps.Count == 0 ? TextBlock.Plain("None", ThemeToken.Muted) : List(gaps), "Differences"), 40));
        if (advice.Count > 0) {
            page.Add(new Panel(List(advice), "Beyond the baseline"));
        }
        return page;
    }

    private static List<Assessment> Problems(IEnumerable<Assessment> assessments) => assessments
        .Where(static assessment => assessment.Severity != AssessmentSeverity.Info)
        .OrderByDescending(static assessment => assessment.Severity).ToList();

    private static Rows List(IEnumerable<Assessment> problems) {
        var rows = new Rows { Gap = 1 };
        foreach (IGrouping<string, Assessment> area in problems.GroupBy(static problem => Area(problem), StringComparer.OrdinalIgnoreCase)) {
            foreach (Assessment problem in area) {
                (string? required, string message) = Split(problem.Message);
                StatusKind status = problem.Severity == AssessmentSeverity.Error ? StatusKind.Fail : StatusKind.Warn;
                rows.Add(required == null ? ViewParts.Finding(status, area.Key, string.Empty, message)
                    : ViewParts.Finding(status, area.Key, string.Empty, $"required  {required}\nfound     {message}"));
            }
        }
        return rows;
    }

    /// <summary>Codes read <c>DesiredState.DMARC.Policy.NotAllowed</c>; the check is the part after the prefix.</summary>
    private static string Area(Assessment problem) {
        string[] parts = (problem.Code ?? string.Empty).Split('.');
        if (parts.Length > 1 && parts[0] == "DesiredState") {
            return parts[1];
        }
        return parts[0].Length > 0 ? parts[0] : problem.Category;
    }

    /// <summary>Separates what is required from what was found, when the message states both.</summary>
    internal static (string? Required, string Message) Split(string message) {
        const string start = "Desired state requires ";
        int but = message.IndexOf(", but ", StringComparison.Ordinal);
        if (!message.StartsWith(start, StringComparison.Ordinal) || but < 0) {
            return (null, message);
        }
        string found = message.Substring(but + ", but ".Length).TrimEnd('.');
        string requirement = message.Substring(start.Length, but - start.Length);
        if (found is "none was found" or "none were found") {
            return (requirement, "nothing");
        }
        return found.StartsWith("found ", StringComparison.Ordinal) ? (requirement, found.Substring("found ".Length)) : (null, message);
    }
}
