using System.Collections.Generic;

namespace DomainDetective.Tests;

public class TestAssessmentSplit
{
    [Fact]
    public void SplitTitlesSeparatesBySeverity()
    {
        var assessments = new List<Assessment>
        {
            new() { Severity = AssessmentSeverity.Info, Message = "Info", Code = "I1" },
            new() { Severity = AssessmentSeverity.Warning, Message = "Warn", Code = "W1" },
            new() { Severity = AssessmentSeverity.Error, Message = "Err", Code = "E1" }
        };

        var (positives, negatives, remediations) = AssessmentSplit.SplitTitles(assessments);

        Assert.Single(positives);
        Assert.Contains("Info", positives);

        Assert.Single(negatives);
        Assert.Contains("Warn", negatives);

        Assert.Single(remediations);
        Assert.Contains("Err", remediations);
    }
    [Theory]
    [InlineData("CAA.PersistentValidation.NotChecked")]
    [InlineData("DNSSEC.NameServer.NotChecked")]
    [InlineData("TLS.Cipher.ScanIncomplete")]
    [InlineData("HTTPSRECORDS.Http3.Unknown")]
    public void AnUnfinishedCheckIsNeitherGoodNorBadNews(string code)
    {
        var assessments = new List<Assessment> { new() { Severity = AssessmentSeverity.Info, Message = "Not checked", Code = code } };

        var (positives, negatives, remediations) = AssessmentSplit.SplitTitles(assessments);

        Assert.Empty(positives);
        Assert.Empty(negatives);
        Assert.Empty(remediations);
        Assert.Empty(RecommendationEngine.FromPositives(assessments));
        Assert.Empty(DomainDetective.Views.OverviewRecommendationFilter.ForPositives(assessments));
    }
}
