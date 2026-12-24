using System;
using System.Collections.Generic;
using System.Linq;
using ConsoleMonster.Layout;
using ConsoleMonster.Styling;
using ConsoleMonster.Widgets;

namespace DomainDetective.Reports.Console;

/// <summary>Draws the analysis of an email message or its ARC headers: the verdict, what it rests on, what to do and the evidence.</summary>
public static class MessageConsoleView {
    /// <summary>Draws message evidence in the words of the other report formats.</summary>
    public static IWidget Build(MessageEvidenceReport report) {
        if (report == null) throw new ArgumentNullException(nameof(report));
        MessageHeaderReportBrief brief = report.Brief;
        StatusKind status = brief.Findings.Any(static finding => finding.Severity == AssessmentSeverity.Error) ? StatusKind.Fail
            : brief.Findings.Count > 0 ? StatusKind.Warn : StatusKind.Info;
        var verdict = new Rows { Gap = 1 };
        verdict.Add(ViewParts.Finding(status, brief.Summary, string.Empty, string.Empty));
        foreach (Assessment finding in brief.Findings) {
            verdict.Add(ViewParts.Finding(finding.Severity == AssessmentSeverity.Error ? StatusKind.Fail : StatusKind.Warn,
                MessageHeaderReport.VisibleText(finding.Message), finding.Code ?? string.Empty, string.Empty));
        }

        var page = new Rows { Gap = 1 }
            .Add(new HeaderBar(brief.SubjectLabel.Length > 0 ? brief.SubjectLabel : "Email message") { Subtitle = report.ContextLabel })
            .Add(new Panel(verdict, "Assessment"))
            .Add(new Panel(new Rows(brief.Evidence.Select(static text => (IWidget)TextBlock.Plain(text)).ToArray()) { Gap = 1 }, "What the evidence shows"));
        if (brief.Actions.Count > 0) {
            var actions = new Rows { Gap = 1 };
            foreach (RecommendationAdvice action in brief.Actions) {
                actions.Add(ViewParts.Finding(StatusKind.Info, MessageHeaderReport.VisibleText(action.Title), string.Empty,
                    string.Join("\n", new[] { action.How, action.Why, action.Verify }.Select(MessageHeaderReport.VisibleText).Where(static text => text.Length > 0))));
            }
            page.Add(new Panel(actions, "What to do"));
        }
        foreach (MessageHeaderReport.Section section in report.Sections) {
            if (Section(section) is { } drawn) {
                page.Add(new Panel(drawn, section.Title));
            }
        }
        return page;
    }

    /// <summary>A section without the rows and columns that hold nothing.</summary>
    private static IWidget? Section(MessageHeaderReport.Section section) {
        if (section.Columns.Count == 2) {
            IReadOnlyList<string>[] named = section.Rows.Where(static row => row[1].Length > 0).ToArray();
            var values = new KeyValueList();
            foreach (IReadOnlyList<string> row in named) {
                values.Value(row[0], row[1]);
            }
            return named.Length > 0 ? values : null;
        }
        int[] used = Enumerable.Range(0, section.Columns.Count).Where(column => section.Rows.Any(row => row[column].Length > 0)).ToArray();
        if (used.Length == 0) {
            return null;
        }
        var table = new Table();
        foreach (int column in used) {
            table.Column(section.Columns[column]);
        }
        foreach (IReadOnlyList<string> row in section.Rows) {
            table.PlainRow(used.Select(column => row[column]).ToArray());
        }
        return table;
    }
}
