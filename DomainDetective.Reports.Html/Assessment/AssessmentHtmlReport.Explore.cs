using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using DomainDetective.Reports;
using static DomainDetective.Reports.AssessmentReportWording;
using HtmlForgeX;

namespace DomainDetective.Reports.Html;

public static partial class AssessmentHtmlReport {
    private const string ChecksExplorer = "dd-checks";
    private const string FindingsExplorer = "dd-findings";
    private const string AllChecksView = "all";

    private sealed class CheckRow {
        public DomainAssessment Domain { get; set; } = null!;
        public CheckAssessment Check { get; set; } = null!;
        public string Target { get; set; } = string.Empty;
    }

    private sealed class FindingRow {
        public CheckRow Owner { get; set; } = null!;
        public CheckFinding Finding { get; set; } = null!;
        /// <summary>The check's target and the finding's position in it: stable for one report.</summary>
        public string Id { get; set; } = string.Empty;
    }

    private static string ActionKey(int index) => "priority-" + index.ToString(CultureInfo.InvariantCulture);

    /// <summary>
    /// Every check and every finding across the report as filterable tables. Each row links to its check, so a reader can
    /// go through "every DMARC warning" or "every finding on one name server".
    /// </summary>
    private static void RenderExplore(AppPage page, DomainAssessmentReport report, CheckIds ids, AssessmentHtmlOptions options) {
        var actionByTarget = new Dictionary<string, string>(StringComparer.Ordinal);
        int position = 0;
        foreach (var action in DoFirstGroups(report)) {
            foreach (var member in action.Members) actionByTarget[ids.Check(member.Domain, member.Check)] = ActionKey(position);
            position++;
        }
        List<CheckRow> checks = report.Domains
            .SelectMany(d => d.Checks.Select(c => new CheckRow { Domain = d, Check = c, Target = ids.Check(d, c) }))
            .ToList();
        List<FindingRow> findings = checks
            .SelectMany(row => row.Check.Findings.Where(f => options.ShowInfoFindings || f.Severity != AssessmentSeverity.Info)
                .Select((f, i) => new FindingRow { Owner = row, Finding = f, Id = row.Target + "/" + i.ToString(CultureInfo.InvariantCulture) }))
            .ToList();
        string gap = OutcomeLabel(CheckOutcome.Incomplete);
        string error = OutcomeLabel(CheckOutcome.Error), warning = OutcomeLabel(CheckOutcome.Warning), pass = OutcomeLabel(CheckOutcome.Pass);

        ReportDataset<CheckRow> checkData = ReportDataset.Create("checks", checks, columns => {
            columns.KeySelector = static r => r.Target;
            columns.Column("check", static r => CheckLink(r.Check.Title, r.Target), c => {
                c.Label = "Check";
                c.RowHeader = true;
                c.Link = ColumnLink.FromCells();
            });
            columns.Column("outcome", static r => ReportCell.Toned(OutcomeLabel(r.Check.Outcome), OutcomeTone(r.Check.Outcome)), c => c.Label = "Outcome");
            columns.Column("domain", static r => r.Domain.Domain, c => c.Label = "Domain");
            columns.Column("area", static r => AreaLabel(r.Check.Area), c => c.Label = "Area");
            columns.Column("headline", static r => Headline(r.Check) is { } m ? m.Label + ": " + m.Value : null, c => c.Label = "Key number");
            columns.Column("score", static r => r.Check.Scored ? r.Check.Score : null, c => c.Label = "Score");
            columns.Column("topFinding", static r => TopFinding(r.Check), c => {
                c.Label = "Top finding";
                c.Wrap = true;
                c.MaxLines = 2;
            });
            columns.Column("errors", static r => r.Check.ErrorCount, c => Hide(c, "Errors"));
            columns.Column("warnings", static r => r.Check.WarningCount, c => Hide(c, "Warnings"));
            columns.Column("keyNumbers", static r => r.Check.Metrics.Count == 0 ? null : string.Join(" · ", r.Check.Metrics.Select(static m => m.Label + ": " + m.Value)), c => Hide(c, "Key numbers"));
            columns.Column("summary", static r => r.Check.Summary ?? r.Check.Description, c => Hide(c, "Summary"));
            columns.Column("evidence", static r => r.Check.EvidenceComplete ? "Complete" : "Incomplete", c => Hide(c, "Evidence"));
            // Links from "Do these first" filter on this key, so two findings that share a title stay apart.
            columns.Column("action", r => actionByTarget.TryGetValue(r.Target, out string? key) ? key : null, c => {
                Hide(c, "Action");
                c.ShowInDrawer = false;
            });
        });

        ReportDataset<FindingRow> findingData = ReportDataset.Create("findings", findings, columns => {
            columns.KeySelector = static r => r.Id;
            columns.Column("check", static r => CheckLink(r.Owner.Check.Title, r.Owner.Target), c => {
                c.Label = "Check";
                c.RowHeader = true;
                c.Link = ColumnLink.FromCells();
            });
            columns.Column("severity", static r => ReportCell.Toned(FindingLabel(r.Finding), FindingTone(r.Finding)), c => c.Label = "Severity");
            columns.Column("domain", static r => r.Owner.Domain.Domain, c => c.Label = "Domain");
            columns.Column("message", static r => r.Finding.Message, c => {
                c.Label = "Finding";
                c.Wrap = true;
            });
            columns.Column("where", static r => Where(r.Finding, r.Owner.Domain), c => {
                c.Label = "Where";
                c.Monospace = true;
            });
            columns.Column("code", static r => r.Finding.Code, c => {
                c.Label = "Code";
                c.Monospace = true;
            });
            columns.Column("area", static r => AreaLabel(r.Owner.Check.Area), c => c.Label = "Area");
        });

        bool attention = checks.Any(static r => NeedsAttention(r.Check));
        page.Headline("Every check and finding", headline => headline.Summary = "Filter from any column header, or open a check for its full result.");
        page.Tabs(tabs => {
            tabs.Id = "explore-tabs";
            tabs.Tab("Checks", tab => {
                tab.Id = "explore-checks";
                tab.Badge = N(checks.Count);
                tab.Grid(checkData, view => {
                    view.Id = ChecksExplorer;
                    view.Label = "Checks";
                    view.Exports = GridExports.Office;
                    view.SuggestedView("attention", "Needs attention", v => {
                        v.Filter("outcome", FilterOperator.In, error, warning, gap).SortBy("score");
                        v.Default = attention;
                    });
                    view.SuggestedView(AllChecksView, "All checks", v => {
                        v.SortBy("domain");
                        v.Default = !attention;
                    });
                    view.SuggestedView("error", "Errors", v => v.Filter("outcome", FilterOperator.Equal, error));
                    view.SuggestedView("warning", "Warnings", v => v.Filter("outcome", FilterOperator.Equal, warning));
                    view.SuggestedView("gaps", "Couldn't check", v => v.Filter("evidence", FilterOperator.Equal, "Incomplete"));
                    view.SuggestedView("passed", "Passed", v => v.Filter("outcome", FilterOperator.Equal, pass));
                });
            });
            tabs.Tab("Findings", tab => {
                tab.Id = "explore-findings";
                tab.Badge = N(findings.Count);
                tab.Grid(findingData, view => {
                    view.Id = FindingsExplorer;
                    view.Label = "Findings";
                    view.EmptyText = "No warnings or errors were found.";
                    view.Exports = GridExports.Office;
                });
            });
        });
    }

    private static void Hide(ReportColumn column, string label) {
        column.Label = label;
        column.Hidden = true;
        // Each domain's own pages print these details in full.
        column.Print = false;
    }

    private static ReportCell CheckLink(string title, string target) => new(title) { Href = "#" + target };

    private static string? Where(CheckFinding finding, DomainAssessment domain)
        => string.IsNullOrWhiteSpace(finding.Target) || string.Equals(finding.Target, domain.Domain, StringComparison.OrdinalIgnoreCase) ? null : finding.Target;
}
