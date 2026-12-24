using System;
using System.Collections.Generic;
using System.Text.Json.Serialization;

namespace DomainDetective.Views;

public static partial class Converters
{
    /// <summary>Converts a resolver assessment into its report view.</summary>
    public static DnsResolverAssessmentInfo Convert(DnsResolverAssessmentAnalysis analysis)
    {
        Summarize(analysis.Assessments, out var warnCount, out var errCount, out var status);
        var recs = RecommendationEngine.FromProblems(analysis.Assessments);
        var positives = RecommendationEngine.FromPositives(analysis.Assessments);
        var refs = new[]
        {
            new StandardReference { Title = "Extended DNS Errors", Reference = "RFC 8914", Url = "https://www.rfc-editor.org/rfc/rfc8914" },
            new StandardReference { Title = "DNS Security Extensions", Reference = "RFC 4035", Url = "https://www.rfc-editor.org/rfc/rfc4035" }
        };

        return new DnsResolverAssessmentInfo
        {
            Check = HealthCheckType.DNSRESOLVERS,
            Area = AreaForKind(HealthCheckType.DNSRESOLVERS),
            Subject = analysis.Subject,
            ResolverCount = analysis.ResolverCount,
            ExpectedReplies = analysis.ExpectedReplies,
            Replies = analysis.Replies,
            AnswerVariationNote = analysis.AnswerVariationNote,
            Assessments = analysis.Assessments.ToArray(),
            Status = status,
            WarningCount = warnCount,
            ErrorCount = errCount,
            Summary = $"{analysis.ExpectedReplies} of {analysis.Replies.Count} resolver replies as expected",
            Recommendations = recs,
            Positives = positives,
            References = BuildReferences(refs, recs),
            Raw = analysis
        };
    }
}

/// <summary>Report view of <see cref="DnsResolverAssessmentAnalysis"/>.</summary>
public sealed class DnsResolverAssessmentInfo
{
    /// <summary>Gets or sets the check value.</summary>
    public HealthCheckType Check { get; set; }
    /// <summary>Gets or sets the area value.</summary>
    public AnalysisArea Area { get; set; }
    /// <summary>Gets or sets the domain that was asked about.</summary>
    public string? Subject { get; set; }
    /// <summary>Gets or sets the number of resolvers asked.</summary>
    public int ResolverCount { get; set; }
    /// <summary>Gets or sets the number of replies with no problem.</summary>
    public int ExpectedReplies { get; set; }
    /// <summary>Gets or sets every reply, one per resolver and record type.</summary>
    public IReadOnlyList<DnsResolverReply> Replies { get; set; } = Array.Empty<DnsResolverReply>();
    /// <summary>Gets or sets why resolver answers can differ without a fault.</summary>
    public string AnswerVariationNote { get; set; } = string.Empty;
    /// <summary>Gets or sets the assessments value.</summary>
    public IReadOnlyList<Assessment> Assessments { get; set; } = Array.Empty<Assessment>();
    /// <summary>Gets or sets the status value.</summary>
    public string Status { get; set; } = string.Empty;
    /// <summary>Gets or sets the warning count value.</summary>
    public int WarningCount { get; set; }
    /// <summary>Gets or sets the error count value.</summary>
    public int ErrorCount { get; set; }
    /// <summary>Gets or sets the summary value.</summary>
    public string Summary { get; set; } = string.Empty;
    /// <summary>Gets or sets the recommendations value.</summary>
    public IReadOnlyList<RecommendationAdvice> Recommendations { get; set; } = Array.Empty<RecommendationAdvice>();
    /// <summary>Gets or sets the positives value.</summary>
    public IReadOnlyList<RecommendationAdvice> Positives { get; set; } = Array.Empty<RecommendationAdvice>();
    /// <summary>Gets or sets the references value.</summary>
    public IReadOnlyList<string> References { get; set; } = Array.Empty<string>();
    /// <summary>Gets or sets the raw analysis.</summary>
    [JsonIgnore]
    public DnsResolverAssessmentAnalysis Raw { get; set; } = null!;
}
