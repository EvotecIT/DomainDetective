using System.Collections.Generic;
using System.Linq;

namespace DomainDetective.Views;

public static partial class Converters
{
    /// <summary>Executes the convert operation.</summary>
    public static SmimeaRecordInfo Convert(SMIMEAAnalysis analysis)
    {
        var recs = RecommendationEngine.FromProblems(analysis.Assessments);
        var positives = RecommendationEngine.FromPositives(analysis.Assessments);
        var valid = analysis.AnalysisResults?.Count(r => r.ValidSMIMEARecord) ?? 0;
        var total = analysis.AnalysisResults?.Count ?? 0;
        Summarize(analysis.Assessments, out var warnCount, out var errCount, out var status);
        return new SmimeaRecordInfo
        {
            Check = HealthCheckType.SMIMEA,
            Area = AreaForKind(HealthCheckType.SMIMEA),
            Subject = analysis.Subject,
            NumberOfRecords = total,
            ValidRecords = valid,
            HasInvalidRecords = total > 0 && valid < total,
            Records = (analysis.AnalysisResults ?? new List<SMIMEARecordAnalysis>()).Select(static r => new SmimeaRecordDetail {
                Valid = r.ValidSMIMEARecord,
                Record = r.SmimeaRecord,
                Usage = r.CertificateUsage,
                Selector = r.SelectorField,
                MatchingType = r.MatchingTypeField,
                CertificateData = r.CertificateAssociationData
            }).ToList(),
            Assessments = analysis.Assessments.ToArray(),
            Status = status,
            WarningCount = warnCount,
            ErrorCount = errCount,
            Summary = total == 0 ? "No SMIMEA record is published" : $"{valid} of {total} records are valid",
            Recommendations = recs,
            Positives = positives,
            References = new[] { "https://www.rfc-editor.org/rfc/rfc8162" },
            Raw = analysis
        };
    }
}

/// <summary>Provides smimea record info functionality.</summary>
public class SmimeaRecordInfo
{
    /// <summary>Gets or sets the check value.</summary>
    public HealthCheckType Check { get; set; }
    /// <summary>Gets or sets the area value.</summary>
    public AnalysisArea Area { get; set; }
    /// <summary>Gets or sets the subject value.</summary>
    public string? Subject { get; set; }
    /// <summary>Gets or sets the number of records value.</summary>
    public int NumberOfRecords { get; set; }
    /// <summary>Gets or sets the valid records value.</summary>
    public int ValidRecords { get; set; }
    /// <summary>Gets or sets the has invalid records value.</summary>
    public bool HasInvalidRecords { get; set; }
    /// <summary>Published records.</summary>
    public IReadOnlyList<SmimeaRecordDetail> Records { get; set; } = System.Array.Empty<SmimeaRecordDetail>();
    /// <summary>Gets or sets the assessments value.</summary>
    public IReadOnlyList<Assessment> Assessments { get; set; } = null!;
    /// <summary>Gets or sets the status value.</summary>
    public string Status { get; set; } = null!;
    /// <summary>Gets or sets the warning count value.</summary>
    public int WarningCount { get; set; }
    /// <summary>Gets or sets the error count value.</summary>
    public int ErrorCount { get; set; }
    /// <summary>Gets or sets the summary value.</summary>
    public string Summary { get; set; } = null!;
    /// <summary>Gets or sets the recommendations value.</summary>
    public IReadOnlyList<RecommendationAdvice> Recommendations { get; set; } = null!;
    /// <summary>Gets or sets the positives value.</summary>
    public IReadOnlyList<RecommendationAdvice> Positives { get; set; } = null!;
    /// <summary>Gets or sets the references value.</summary>
    public IReadOnlyList<string> References { get; set; } = null!;
    /// <summary>Gets or sets the raw value.</summary>
    public SMIMEAAnalysis Raw { get; set; } = null!;
}

/// <summary>One published SMIMEA record.</summary>
public sealed class SmimeaRecordDetail
{
    /// <summary>True when the record is well formed.</summary>
    public bool Valid { get; set; }
    /// <summary>Record as published.</summary>
    public string Record { get; set; } = string.Empty;
    /// <summary>How the certificate is to be used.</summary>
    public string Usage { get; set; } = string.Empty;
    /// <summary>Which part of the certificate the record covers.</summary>
    public string Selector { get; set; } = string.Empty;
    /// <summary>Whether the data is the certificate itself or a hash of it.</summary>
    public string MatchingType { get; set; } = string.Empty;
    /// <summary>Certificate data as published.</summary>
    public string CertificateData { get; set; } = string.Empty;
}
