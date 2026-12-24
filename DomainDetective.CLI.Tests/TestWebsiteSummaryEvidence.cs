using Xunit.Abstractions;

namespace DomainDetective.CLI.Tests;

[Collection("HttpListener")]
public class TestWebsiteSummaryEvidence {
    private readonly ITestOutputHelper _output;
    public TestWebsiteSummaryEvidence(ITestOutputHelper output) => _output = output;

    [Theory]
    [InlineData(AssessmentSeverity.Warning, "Warning")]
    [InlineData(AssessmentSeverity.Error, "Error")]
    public void WebsiteCompositeRetainsItsTypedStatusAndFindings(AssessmentSeverity severity, string expected) {
        using var source = new DomainHealthCheck();
        source.HttpAnalysis.Assessments.Add(new Assessment { Severity = severity, Message = "Synthetic website finding" });
        using var health = source.FilterAnalyses(new[] { HealthCheckType.WEBSITE });
        var view = Assert.IsType<DomainDetective.Views.WebsiteInfo>(health.GetAnalysisMap()[HealthCheckType.WEBSITE]);
        Assert.Equal(expected, view.Status);
        using var output = new ConsoleCapture(160);
        OutputFormatters.FormatAsSelectedSummary(health, new[] { HealthCheckType.WEBSITE }, new HashSet<HealthCheckType> { HealthCheckType.WEBSITE });
        _output.WriteLine(output.Results);
        Assert.Contains(expected, output.Results);
        Assert.Contains(view.Summary.Trim(), output.Results);
    }
}
