using System.Net;
using AngleSharp.Html.Parser;
using DomainDetective.Reports;
using DomainDetective.Reports.Html;
using DomainDetective.Reports.Markdown;
using Wording = DomainDetective.Reports.AssessmentReportWording;

namespace DomainDetective.Tests.Reports;

public class TestAssessmentReportWording {
    [Theory]
    [InlineData(CheckOutcome.Warning, "warning")]
    [InlineData(CheckOutcome.Error, "danger")]
    [InlineData(CheckOutcome.Incomplete, "muted")]
    public void MultiDomainControlsUseTheWorstStatus(CheckOutcome outcome, string tone) {
        var report = AssessmentExportFixture.Create(3);
        foreach (var domain in report.Domains) {
            var certificate = domain.Checks.Single(check => check.Key == "cert");
            certificate.Outcome = outcome;
            certificate.EvidenceComplete = outcome != CheckOutcome.Incomplete;
        }
        Assert.Equal(tone, new AssessmentHtmlReader(report).Control("Certificate").Tone);
    }

    [Fact]
    public void InformationalAreaShowsNoResultAndScoredAreasUseTheirStatusTone() {
        var reader = new AssessmentHtmlReader(AssessmentExportFixture.Create(2));
        var other = reader.Area("Other");
        Assert.Equal(new[] { "info" }, other.Tones);
        Assert.DoesNotContain("Score", other.Detail);
        var web = reader.Area("Web");
        Assert.Contains("warning", web.Tones);
        Assert.StartsWith("Score 85", web.Detail);
    }

    [Theory]
    [InlineData(1, "The 1 check passes.")]
    [InlineData(2, "All 2 checks pass.")]
    public void PassingAreaUsesCountAgreement(int count, string expected) {
        var report = CreateArea(count, CheckOutcome.Pass);
        Assert.Equal(expected, Wording.AreaLine(report, report.Domains[0].Checks));
        Assert.Equal(count == 1 ? "1 check in 1 area: 1 passed." : "2 checks in 1 area: 2 passed.", Wording.ReportVerdictDetail(report));
    }

    [Theory]
    [InlineData(1, "Informational check only.")]
    [InlineData(2, "Informational checks only.")]
    public void InformationalAreaUsesCountAgreement(int count, string expected) {
        var report = CreateArea(count, CheckOutcome.Info);
        Assert.Equal(expected, Wording.AreaLine(report, report.Domains[0].Checks));
        Assert.Equal(count == 1 ? "1 check in 1 area: 0 passed, 1 informational." : "2 checks in 1 area: 0 passed, 2 informational.", Wording.ReportVerdictDetail(report));
    }

    [Theory]
    [InlineData(CheckOutcome.Pass, "1 check in 1 area: 1 passed.")]
    [InlineData(CheckOutcome.Info, "1 check in 1 area: 0 passed, 1 informational.")]
    public void HtmlArtifactUsesSingletonAreaWording(CheckOutcome outcome, string expected) {
        var report = CreateArea(1, outcome);
        string html = WebUtility.HtmlDecode(AssessmentHtmlReport.Render(report));
        Assert.Contains(expected, html);
        Assert.DoesNotContain("All 1 check pass.", html);
    }

    [Theory]
    [InlineData(1, "1 check needs attention; none has errors.")]
    [InlineData(2, "2 checks need attention; none has errors.")]
    public void WarningVerdictUsesCountAgreement(int count, string expected) {
        var report = CreateArea(count, CheckOutcome.Warning);
        Assert.Equal(expected, Wording.ReportVerdict(report));
    }

    [Theory]
    [InlineData(1, "No grade yet: 1 scored check could not be judged.")]
    [InlineData(2, "No grade yet: 2 scored checks could not be judged.")]
    public void IncompleteScoreNoteUsesCountAgreementInHtmlAndMarkdown(int count, string expected) {
        var report = CreateArea(count, CheckOutcome.Incomplete);
        // A completed area doesn't give the report a grade while Security is incomplete.
        report.Domains[0].Checks.Add(new CheckAssessment {
            Key = "dns", Title = "DNS", Area = AnalysisArea.DNS, Outcome = CheckOutcome.Pass, Scored = true, Score = 100
        });
        report.Domains[0].Areas.Add(new AreaScore { Area = AnalysisArea.DNS, Checks = 1, Score = 100 });
        Assert.Equal(expected, Wording.ScoreNote(report));
        Assert.Equal(expected, Assert.Single(new AssessmentHtmlReader(report).Tiles("Overall grade")).Note);
        Assert.Contains(expected, AssessmentMarkdownReport.Render(report));
    }

    [Theory]
    [InlineData(0, "Mail")]
    [InlineData(1, "Mail · 2 findings")]
    [InlineData(3, "Mail · 4 findings")]
    public void ActionSourceUsesCountAgreement(int additionalFindings, string expected) {
        var check = new CheckAssessment { Area = AnalysisArea.Mail, ErrorCount = 1, WarningCount = additionalFindings };
        Assert.Equal(expected, Wording.DoFirstSource(check));
    }

    private static DomainAssessmentReport CreateArea(int count, CheckOutcome outcome) {
        var report = new DomainAssessmentReport();
        var domain = new DomainAssessment { Domain = "example.test" };
        for (int index = 0; index < count; index++) {
            domain.Checks.Add(new CheckAssessment {
                Key = "check" + index, Title = "Check " + index, Area = AnalysisArea.Security,
                Outcome = outcome, Scored = outcome != CheckOutcome.Info,
                EvidenceComplete = outcome != CheckOutcome.Incomplete,
                Score = outcome == CheckOutcome.Pass ? 100 : null
            });
        }
        domain.Areas.Add(new AreaScore { Area = AnalysisArea.Security, Checks = count, Score = outcome == CheckOutcome.Pass ? 100 : null });
        report.Domains.Add(domain);
        return report;
    }
}
