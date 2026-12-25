using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.Json.Serialization;

namespace DomainDetective.Views;

public static partial class Converters {
    /// <summary>Converts an HTTPS record analysis into its report view.</summary>
    public static HttpsRecordsInfo Convert(HttpsRecordsAnalysis analysis) {
        Summarize(analysis.Assessments, out var warnCount, out var errCount, out var status);
        if (!analysis.LookupComplete && errCount == 0) {
            status = "Incomplete";
        }
        var recs = RecommendationEngine.FromProblems(analysis.Assessments);
        var positives = RecommendationEngine.FromPositives(analysis.Assessments);
        var refs = new[] {
            new StandardReference { Title = "HTTPS records", Reference = "RFC 9460", Url = "https://www.rfc-editor.org/rfc/rfc9460" },
            new StandardReference { Title = "Encrypted Client Hello", Reference = "RFC 9849", Url = "https://www.rfc-editor.org/rfc/rfc9849" }
        };
        int count = analysis.Records.Count;
        bool usable = analysis.Records.Any(static record => !record.Ignored && record.EchConfigs.Any(static config => config.Usable));
        bool published = analysis.Records.Any(static record => record.HasEch);
        return new HttpsRecordsInfo {
            Check = HealthCheckType.HTTPSRECORDS,
            Area = AreaForKind(HealthCheckType.HTTPSRECORDS),
            Subject = analysis.Subject,
            LookupComplete = analysis.LookupComplete,
            EchPublished = published,
            EchUsable = usable,
            Records = analysis.Records,
            Assessments = analysis.Assessments.ToArray(),
            Status = status,
            WarningCount = warnCount,
            ErrorCount = errCount,
            Summary = count > 0 ? $"{count} HTTPS record{(count == 1 ? string.Empty : "s")}, {(usable ? "with" : published ? "with unusable" : "without")} ECH"
                : analysis.LookupComplete ? "No HTTPS records" : "The HTTPS records could not be looked up",
            Recommendations = recs,
            Positives = positives,
            References = BuildReferences(refs, recs),
            Raw = analysis
        };
    }
}

/// <summary>Report view of <see cref="HttpsRecordsAnalysis"/>.</summary>
public sealed class HttpsRecordsInfo {
    /// <summary>Gets or sets the check value.</summary>
    public HealthCheckType Check { get; set; }
    /// <summary>Gets or sets the area value.</summary>
    public AnalysisArea Area { get; set; }
    /// <summary>Gets or sets the domain that was checked.</summary>
    public string? Subject { get; set; }
    /// <summary>Gets or sets whether every lookup of the records was answered.</summary>
    public bool LookupComplete { get; set; }
    /// <summary>Gets or sets whether a record has Encrypted Client Hello settings, usable or not.</summary>
    public bool EchPublished { get; set; }
    /// <summary>Gets or sets whether browsers can use the Encrypted Client Hello settings.</summary>
    public bool EchUsable { get; set; }
    /// <summary>Gets or sets the records with what the servers showed.</summary>
    public IReadOnlyList<HttpsServiceRecord> Records { get; set; } = Array.Empty<HttpsServiceRecord>();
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
    public HttpsRecordsAnalysis Raw { get; set; } = null!;
}
