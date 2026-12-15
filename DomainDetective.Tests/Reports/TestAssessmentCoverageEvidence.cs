using System.Text.RegularExpressions;
using DomainDetective.Reports;
using DomainDetective.Reports.Html;
using DomainDetective.Views;

namespace DomainDetective.Tests.Reports;

public class TestAssessmentCoverageEvidence {
    [Theory]
    [InlineData(false, false, 1, 0)]
    [InlineData(true, false, 0, 0)]
    [InlineData(false, true, 0, 1)]
    [InlineData(true, true, 0, 1)]
    public void CoverageBarsCountCompletedPassesAndRetainKnownFindings(bool incomplete, bool warning, int passed, int failed) {
        // A discovered MX with an unfinished address lookup is a reachable partial result.
        var view = new MxInfo {
            Subject = "example.test", Check = HealthCheckType.MX,
            MxRecordExists = true, MxRecords = new[] { "10 mail.example.test" },
            AddressQueryFailed = incomplete, Status = incomplete ? "Incomplete" : "OK",
            Assessments = warning ? new[] {
                new Assessment { Severity = AssessmentSeverity.Warning, Code = "MX.Fixture.Warning", Message = "A known MX warning." }
            } : Array.Empty<Assessment>()
        };
        var control = new MxInfo {
            Subject = "control.test", Check = HealthCheckType.MX,
            MxRecordExists = true, MxRecords = new[] { "10 mail.control.test" }, Status = "OK"
        };
        var report = DomainAssessmentBuilder.Build(new object[] { view, control });
        var check = Assert.Single(Assert.Single(report.Domains, domain => domain.Domain == "example.test").Checks);
        Assert.Equal(!incomplete, check.EvidenceComplete);
        Assert.Equal(failed, check.WarningCount);
        if (incomplete) {
            // Missing evidence lowers coverage, never the score: a check that already shows a warning keeps it.
            if (failed > 0) Assert.NotNull(check.Score); else Assert.Null(check.Score);
        }

        // Print writes the coverage table out in full, one column per domain in report order.
        var html = new AssessmentHtmlReader(AssessmentHtmlReport.Build(report).ToHtml(HtmlForgeX.RenderOutput.Print));
        var row = html.Document.QuerySelectorAll("tr").Single(item => item.QuerySelector("a[href='#domain-example-test-mx']") != null && item.QuerySelector("a[href='#domain-control-test-mx']") != null);
        string Cell(string domain) => row.QuerySelector("a[href='#domain-" + domain + "-test-mx']")!.Closest("td")!.TextContent;
        Assert.Contains("Pass", Cell("control"));
        Assert.Contains(passed > 0 ? "Pass" : failed > 0 ? "Warning" : "Couldn't check", Cell("example"));
    }
}
