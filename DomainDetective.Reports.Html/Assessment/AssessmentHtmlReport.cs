using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using DomainDetective.Profiles;
using DomainDetective.Reports;
using static DomainDetective.Reports.AssessmentReportWording;
using HtmlForgeX;

namespace DomainDetective.Reports.Html;

/// <summary>Options for <see cref="AssessmentHtmlReport"/>.</summary>
public sealed class AssessmentHtmlOptions {
    /// <summary>Brand shown in the report bar. Defaults to "DomainDetective".</summary>
    public string Brand { get; set; } = "DomainDetective";

    /// <summary>Optional subtitle. Defaults to the assessed domains and generation time.</summary>
    public string? Subtitle { get; set; }

    /// <summary>Initial theme. Defaults to the viewer's system preference.</summary>
    public ThemeMode Theme { get; set; } = ThemeMode.Auto;

    /// <summary>Include informational findings next to warnings and errors. Defaults to false.</summary>
    public bool ShowInfoFindings { get; set; }

    /// <summary>Number of items in the summary's "Do these first" list before it expands. Defaults to 3.</summary>
    public int FixFirstCount { get; set; } = 3;

    /// <summary>Earlier assessment of the same domains. When set, the report gets a page with what changed since.</summary>
    public DomainAssessmentReport? Previous { get; set; }
}

/// <summary>
/// Renders a <see cref="DomainAssessmentReport"/> as a single-file HTML assessment: a summary with the overall score
/// and what to fix first, a coverage matrix across domains, and one page per domain with every check, its findings,
/// evidence and guidance. The file holds everything it uses, so it opens without internet access.
/// </summary>
public static partial class AssessmentHtmlReport {
    private const string SummaryPage = "summary";
    private const string ExplorePage = "explore";

    /// <summary>Builds the assessment from views and writes the HTML report.</summary>
    /// <param name="path">Output file path.</param>
    /// <param name="items">View objects produced by <c>DomainDetective.Views.Converters</c>.</param>
    /// <param name="assessmentOptions">Model options.</param>
    /// <param name="htmlOptions">Rendering options.</param>
    /// <param name="openInBrowser">Open the file after saving.</param>
    /// <returns>The assessment the report was rendered from.</returns>
    public static DomainAssessmentReport Generate(string path, IReadOnlyList<object> items, DomainAssessmentOptions? assessmentOptions = null,
        AssessmentHtmlOptions? htmlOptions = null, bool openInBrowser = false) {
        DomainAssessmentReport report = DomainAssessmentBuilder.Build(items, assessmentOptions);
        Generate(path, report, htmlOptions, openInBrowser);
        return report;
    }

    /// <summary>Writes the HTML report for an assessment.</summary>
    /// <param name="path">Output file path.</param>
    /// <param name="report">Assessment to render.</param>
    /// <param name="options">Rendering options.</param>
    /// <param name="openInBrowser">Open the file after saving.</param>
    public static void Generate(string path, DomainAssessmentReport report, AssessmentHtmlOptions? options = null, bool openInBrowser = false) {
        if (string.IsNullOrWhiteSpace(path)) throw new ArgumentException("An output path is required.", nameof(path));
        ReportPackage package = Build(report, options);
        Directory.CreateDirectory(Path.GetDirectoryName(Path.GetFullPath(path)) ?? ".");
        if (openInBrowser) package.App.Open(path);
        else package.Save(path);
    }

    /// <summary>Renders the report to an HTML string.</summary>
    /// <param name="report">Assessment to render.</param>
    /// <param name="options">Rendering options.</param>
    /// <returns>The HTML document.</returns>
    public static string Render(DomainAssessmentReport report, AssessmentHtmlOptions? options = null) => Build(report, options).ToHtml();

    /// <summary>Builds the HtmlForgeX report for an assessment, ready to save, print or extend.</summary>
    /// <param name="report">Assessment to render.</param>
    /// <param name="options">Rendering options.</param>
    /// <returns>The report.</returns>
    public static ReportPackage Build(DomainAssessmentReport report, AssessmentHtmlOptions? options = null) {
        if (report == null) throw new ArgumentNullException(nameof(report));
        options ??= new AssessmentHtmlOptions();
        var ids = new CheckIds(report);
        var package = new ReportPackage(report.Title) {
            Subtitle = options.Subtitle ?? DefaultSubtitle(report),
            Navigation = NavigationLayout.Sidebar,
            Theme = new Theme { Mode = options.Theme },
            Delivery = ReportDelivery.SingleFile,
            // The subtitle and the About page say when the assessment ran.
            ShowProvenance = false
        };
        package.Brand.Name = options.Brand;

        int attention = report.Domains.Sum(static d => d.Checks.Count(NeedsAttention));
        bool anyError = report.Domains.Any(static d => d.ErrorChecks > 0);
        package.Page(SummaryPage, "Summary", page => {
            page.Icon = Icons.LayoutDashboard;
            RenderSummary(page, report, ids, options);
        });
        if (options.Previous != null) {
            AssessmentChanges changes = AssessmentComparer.Compare(options.Previous, report);
            package.Page("changes", "Changes", page => {
                page.Icon = Icons.History;
                page.Detail = "Since the earlier result";
                Badge(page, changes.Changes.Count(static change => change.Direction == ChangeDirection.Worse),
                    changes.Changes.Any(static change => change.Direction == ChangeDirection.Worse && change.Importance == ChangeImportance.High));
                RenderChanges(page, report, changes, ids);
            });
        }
        package.Page(ExplorePage, "Explore", page => {
            page.Icon = Icons.ListCheck;
            page.Detail = "Every check and finding";
            page.PrintOrientation = PrintOrientation.Landscape;
            Badge(page, attention, anyError);
            RenderExplore(page, report, ids, options);
        });
        package.Group("Domains", group => {
            foreach (DomainAssessment domain in report.Domains) {
                group.Page(ids.Domain(domain), domain.Domain, page => {
                    page.Icon = Icons.World;
                    page.Detail = domain.Score.HasValue ? $"{domain.Grade} · {domain.Score}" : null;
                    Badge(page, domain.Checks.Count(NeedsAttention), domain.ErrorChecks > 0);
                    RenderDomain(page, domain, ids, options, report.GeneratedAtUtc);
                });
            }
        });
        package.Page("about", "About", page => {
            page.Icon = Icons.InfoCircle;
            RenderAbout(page, report);
        });
        return package;
    }

    private static void Badge(AppPage page, int attention, bool errors) {
        if (attention == 0) return;
        page.Badge = N(attention);
        page.BadgeTone = errors ? Tone.Danger : Tone.Warning;
    }

    private static string DefaultSubtitle(DomainAssessmentReport report) {
        string domains = report.Domains.Count switch {
            0 => "No domains",
            1 => report.Domains[0].Domain,
            <= 3 => string.Join(", ", report.Domains.Select(static d => d.Domain)),
            _ => $"{report.Domains.Count.ToString(CultureInfo.InvariantCulture)} domains"
        };
        return $"{domains} · generated {FormatTime(report.GeneratedAtUtc)}";
    }

    private static void RenderSummary(AppPage page, DomainAssessmentReport report, CheckIds ids, AssessmentHtmlOptions options) {
        List<CheckAssessment> checks = report.Domains.SelectMany(static d => d.Checks).ToList();
        int errors = checks.Count(static c => c.Outcome == CheckOutcome.Error);
        int warnings = checks.Count(static c => c.Outcome == CheckOutcome.Warning);
        int passed = checks.Count(static c => c.Outcome == CheckOutcome.Pass);
        int incomplete = checks.Count(static c => !c.EvidenceComplete);

        page.Headline(ReportVerdict(report, errors, warnings), headline => headline.Summary = ReportVerdictDetail(report, checks));
        page.KpiStrip(kpis => {
            kpis.Kpi("Overall grade", report.Score.HasValue ? report.Grade + " · " + N(report.Score.Value) : "Not graded", kpi => {
                kpi.Lead = true;
                kpi.Tone = ScoreTone(report.Score);
                // The note says how much of the scored weight the grade rests on.
                kpi.Detail = ScoreNote(report);
            });
            kpis.Kpi("Checks with errors", N(errors), kpi => Open(kpi, errors, Tone.Danger, "error"));
            kpis.Kpi("Checks with warnings", N(warnings), kpi => Open(kpi, warnings, Tone.Warning, "warning"));
            // Neutral, not amber: an evidence gap is not a warning about the domain.
            kpis.Kpi("Couldn't check", N(incomplete), kpi => Open(kpi, incomplete, Tone.Muted, "gaps"));
            kpis.Kpi("Passed", N(passed) + " of " + N(checks.Count), kpi => Open(kpi, passed, Tone.Success, "passed"));
        });

        page.Section("Do these first", section => {
            section.Text(report.Domains.Count == 1
                ? "What to fix, most important first. Checks that couldn't run are listed with their area, not here."
                : "Shared findings across domains, ordered by severity and how many domains are affected.", Quiet);
            section.Queue(queue => {
                queue.EmptyText = "Nothing needs attention";
                queue.KeepOrder = true;
                queue.Visible = Math.Max(1, options.FixFirstCount);
                int index = 0;
                foreach (var action in DoFirstGroups(report)) {
                    CheckAssessment check = action.Check;
                    int count = action.Members.Count;
                    string target = count == 1
                        ? "#" + ids.Check(action.Domain, check)
                        : DatasetView.ViewTarget(ChecksExplorer, AllChecksView, t => t.Filter("action", FilterOperator.Equal, ActionKey(index)));
                    queue.Item(DoFirstTitle(check), item => {
                        item.Detail = DoFirstMessage(check);
                        item.Tone = OutcomeTone(check.Outcome);
                        item.Status = OutcomeLabel(check.Outcome);
                        item.Badge = DoFirstSource(check);
                        item.BadgeTone = Tone.Muted;
                        if (report.Domains.Count > 1) item.Fact("Affects", action.AffectedDomains);
                        item.Action = new NextStep {
                            Label = count == 1 ? "Open check" : "Show " + (count == report.Domains.Count ? "all " : string.Empty) + Plural(count, "domain"),
                            Target = target
                        };
                    });
                    index++;
                }
            });
        });

        if (report.Domains.Count > 1 && report.ChromeP256 is { Domains: > 0 } p256) RenderChromeP256(page, report, p256, ids);
        if (report.Domains.Count > 1 && report.RenewalCadence is { Total: > 0 } renewal) RenderRenewalCadence(page, report, renewal, ids);
        if (report.Domains.Count > 1 && report.PostQuantum is { } postQuantum) RenderPostQuantum(page, report, postQuantum, ids);
        RenderAreas(page, report);
        RenderControls(page, report, ids);
        if (report.Domains.Count > 1) RenderRiskByDomain(page, report, ids);
        if (report.Domains.Count > 1) RenderCoverage(page, report, ids);
    }

    /// <summary>A count opens its checks; a count of zero stays quiet.</summary>
    private static void Open(Kpi kpi, int count, Tone tone, string view) {
        if (count == 0) return;
        kpi.Tone = tone;
        kpi.Target = DatasetView.ViewTarget(ChecksExplorer, view);
    }

    /// <summary>One row per area: its score and state, its checks by result, and what to look at.</summary>
    private static void RenderAreas(AppPage page, DomainAssessmentReport report) {
        var areas = DomainAssessmentCatalog.AreaOrder
            .Select(area => (Area: area, Checks: report.Domains.SelectMany(d => d.Checks.Where(c => c.Area == area)).ToList()))
            .Where(static a => a.Checks.Count > 0)
            .ToList();
        if (areas.Count == 0) return;
        DomainRiskProfile? risk = report.Domains.Count == 1 ? report.Domains[0].RiskProfile : null;
        page.Section("Area by area", section => {
            section.Text(report.Domains.Count == 1 ? "Each area's score counts the checks that could be judged." : "Scores are the average across domains.", Quiet);
            section.Distribution(distribution => {
                foreach (var (area, checks) in areas) {
                    (int? score, double? coverage) = DomainAssessmentCatalog.AreaScore(report, area);
                    string state = area == AnalysisArea.Reputation && risk != null ? RiskWord(risk) + ", " + ConfidencePercent(risk)
                        : score.HasValue ? "Score " + N(score.Value) + (coverage is < 0.995 ? " from " + CoveragePercent(coverage) + " of check weight" : string.Empty)
                        : checks.Any(static c => c.Scored) ? "Not judged, evidence incomplete"
                        : AreaStatus(checks);
                    int bad = checks.Count(static c => c.Outcome == CheckOutcome.Error);
                    int warn = checks.Count(static c => c.Outcome == CheckOutcome.Warning);
                    int pass = checks.Count(static c => c.Outcome == CheckOutcome.Pass);
                    int gaps = checks.Count(static c => !c.EvidenceComplete && c.Outcome is not (CheckOutcome.Error or CheckOutcome.Warning or CheckOutcome.Pass));
                    int info = checks.Count - pass - warn - bad - gaps;
                    distribution.Item(AreaLabel(area), checks.Count, item => {
                        item.Unit = checks.Count == 1 ? "check" : "checks";
                        item.Detail = JoinText(state, AreaCounts(checks), AreaMissing(checks));
                        item.Target = DatasetView.ViewTarget(ChecksExplorer, AllChecksView, t => t.Filter("area", FilterOperator.Equal, AreaLabel(area)));
                        item.Segment("Passed", pass, Tone.Success)
                            .Segment("Warnings", warn, Tone.Warning)
                            .Segment("Errors", bad, Tone.Danger)
                            .Segment("Informational", info, Tone.Info)
                            .Segment("Couldn't check", gaps, Tone.Muted);
                    });
                }
            });
        });
    }

    /// <summary>One tile per control: a value a reader understands, coloured by outcome, and a one-line reason.</summary>
    private static void RenderControls(AppPage page, DomainAssessmentReport report, CheckIds ids) {
        var present = ControlChecks(report).ToList();
        if (present.Count == 0) return;
        page.Section("Controls", section => {
            section.Id = "dd-summary-controls";
            section.Text(report.Domains.Count == 1 ? "Each control in a word, and why. Open one for the detail." : "Domains where each control passes.", Quiet);
            section.KpiStrip(kpis => {
                foreach (CheckAssessment first in present) {
                    if (report.Domains.Count == 1) {
                        DomainAssessment domain = report.Domains[0];
                        CheckAssessment check = domain.Checks.First(c => c.Key == first.Key);
                        kpis.Kpi(check.Title, ControlValue(check), kpi => {
                            kpi.Tone = OutcomeTone(check.Outcome);
                            kpi.Detail = ControlReason(check);
                            kpi.Target = "#" + ids.Check(domain, check);
                        });
                        continue;
                    }
                    var results = report.Domains.Select(d => d.Checks.FirstOrDefault(c => c.Key == first.Key)).Where(static c => c != null).Select(static c => c!).ToList();
                    int passing = results.Count(static c => c.Scored && c.Outcome == CheckOutcome.Pass);
                    kpis.Kpi(first.Title, SharedNeutralValue(results) ?? N(passing) + " of " + Plural(results.Count, "domain") + " pass", kpi => {
                        kpi.Tone = results.Any(static c => c.Outcome == CheckOutcome.Error) ? Tone.Danger
                            : results.Any(static c => c.Outcome == CheckOutcome.Warning) ? Tone.Warning
                            : results.Any(static c => !c.EvidenceComplete) ? Tone.Muted
                            : passing == results.Count ? Tone.Success : Tone.Info;
                        string reason = results.Where(static c => c.Outcome != CheckOutcome.Pass).Select(ControlReason).FirstOrDefault(static r => r.Length > 0) ?? string.Empty;
                        if (reason.Length > 0) kpi.Detail = reason;
                        kpi.Target = DatasetView.ViewTarget(ChecksExplorer, AllChecksView, t => t.Filter("check", FilterOperator.Equal, first.Title));
                    });
                }
            });
        });
    }

    // An unscored state every domain shares (no CAA policy) is shown as itself, not as "0 of N pass".
    private static string? SharedNeutralValue(IReadOnlyList<CheckAssessment> results) {
        if (results.Count == 0 || results.Any(static c => c.Scored || c.Outcome != CheckOutcome.Info)) return null;
        string value = ControlValue(results[0]);
        return results.All(c => ControlValue(c) == value) ? value : null;
    }

    /// <summary>Every check across every domain with its key number, each cell opening the check.</summary>
    private static void RenderCoverage(AppPage page, DomainAssessmentReport report, CheckIds ids) {
        List<CheckAssessment> rows = report.Domains
            .SelectMany(static d => d.Checks)
            .GroupBy(static c => c.Key)
            .Select(static g => g.First())
            .OrderBy(static c => AreaIndex(c.Area))
            .ToList();
        ReportDataset<CheckAssessment> coverage = ReportDataset.Create("coverage", rows, columns => {
            columns.Column("key", static r => r.Key, c => {
                c.Hidden = true;
                c.Print = false;
            });
            columns.Column("check", static r => r.Title, c => {
                c.Label = "Check";
                c.RowHeader = true;
                c.Pinned = ColumnPin.Left;
            });
            columns.Column("area", static r => AreaLabel(r.Area), c => c.Label = "Area");
            foreach (DomainAssessment domain in report.Domains) {
                columns.Column(ids.Domain(domain), row => CoverageCell(domain, row.Key, ids), c => {
                    c.Label = domain.Score.HasValue ? $"{domain.Domain} ({domain.Grade})" : domain.Domain;
                    c.Link = ColumnLink.FromCells();
                });
            }
        });
        page.Section("Coverage", section => {
            section.Text("Every check across every domain with its key number. Open a cell for the result.", Quiet);
            section.Grid(coverage, view => {
                view.Id = "dd-coverage";
                view.Label = "Coverage";
            });
        });
    }

    private static ReportCell? CoverageCell(DomainAssessment domain, string key, CheckIds ids) {
        CheckAssessment? check = domain.Checks.FirstOrDefault(c => c.Key == key);
        if (check == null) return null;
        string outcome = OutcomeLabel(check.Outcome);
        CheckMetric? headline = Headline(check);
        // The key number, then the result: a value alone does not say whether it is good.
        string number = headline?.Value is { Length: > 0 and <= 18 } value ? value : "—";
        var cell = new ReportCell(number == "—" ? outcome : number + " · " + outcome) { Text = number, Href = "#" + ids.Check(domain, check) }
            .Badge(outcome, badge => badge.Tone = OutcomeTone(check.Outcome));
        cell.Title = JoinText(outcome, headline == null ? null : headline.Label + ": " + headline.Value,
            check.ErrorCount + check.WarningCount > 0 ? Plural(check.ErrorCount + check.WarningCount, "finding") : null);
        return cell;
    }

    private static void RenderAbout(AppPage page, DomainAssessmentReport report) {
        page.Section("How this report is scored", section => section.Facts(facts => {
            foreach (var fact in ScoringFacts) facts.Fact(fact.Key, fact.Value);
            if (report.Domains.FirstOrDefault(static d => d.RiskProfile != null)?.RiskProfile is { } profile) {
                facts.Fact("Risk profile", RiskScaleNote + " Rules " + profile.RuleVersion + ".");
            }
            facts.Fact("Generated", FormatTime(report.GeneratedAtUtc));
        }));
        if (report.UnassignedInputs.Count == 0) return;
        page.Section("Inputs without a domain", section => {
            section.Text("Results that did not name a domain and are not shown elsewhere.", Quiet);
            section.Facts(facts => {
                foreach (var group in report.UnassignedInputs.GroupBy(static n => n, StringComparer.Ordinal)) facts.Fact(group.Key, N(group.Count()));
            });
        });
    }

    private static void Quiet(Text text) => text.Tone = Tone.Muted;

    private static string N(int value) => value.ToString("N0", CultureInfo.InvariantCulture);
}
