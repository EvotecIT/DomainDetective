using System.Collections.Generic;

namespace DomainDetective.Views;

public static partial class Converters
{
    /// <summary>Executes the convert operation.</summary>
    public static DnssecStatusInfo Convert(DnsSecAnalysis analysis)
    {
        Summarize(analysis.Assessments, out var warnCount, out var errCount, out var status);
        var recs = RecommendationEngine.FromProblems(analysis.Assessments);
        var positives = RecommendationEngine.FromPositives(analysis.Assessments);
        return new DnssecStatusInfo
        {
            Check = HealthCheckType.DNSSEC,
            Area = AreaForKind(HealthCheckType.DNSSEC),
            Subject = analysis.Subject ?? string.Empty,
            AuthenticData = analysis.AuthenticData,
            DsAuthenticData = analysis.DsAuthenticData,
            DsMatch = analysis.DsMatch,
            ChainValid = analysis.ChainValid,
            ValidationStatus = analysis.ValidationStatus,
            ValidatedZone = analysis.ValidatedZone ?? string.Empty,
            ValidationMethod = analysis.ValidationMethod,
            DsRecords = analysis.DsRecords,
            DsRecordsRead = analysis.DsRecordsRead,
            NameServers = analysis.NameServers,
            CdsRecords = analysis.CdsRecords,
            Nsec3Iterations = analysis.Nsec3Iterations,
            MetadataQueriesComplete = analysis.MetadataQueriesComplete,
            MetadataQueryFailures = analysis.MetadataQueryFailures,
            RootAnchorExpiration = analysis.RootAnchorExpiration,
            Assessments = analysis.Assessments.ToArray(),
            Status = status,
            WarningCount = warnCount,
            ErrorCount = errCount,
            Summary = $"{analysis.ValidationStatus}; zone {analysis.ValidatedZone ?? "unknown"}; DS {(analysis.DsMatch ? "match" : "check")}",
            Recommendations = recs,
            Positives = positives,
            References = new [] { "https://www.rfc-editor.org/rfc/rfc4035" },
            Raw = analysis
        };
    }
}

/// <summary>Provides dnssec status info functionality.</summary>
public class DnssecStatusInfo
{
    /// <summary>Whether all optional DNSSEC metadata queries completed successfully.</summary>
    public bool MetadataQueriesComplete { get; set; }
    /// <summary>Unavailable metadata queries and their failure reasons.</summary>
    public IReadOnlyList<string> MetadataQueryFailures { get; set; } = System.Array.Empty<string>();
    /// <summary>Gets or sets the check value.</summary>
    public HealthCheckType Check { get; set; }
    /// <summary>Gets or sets the area value.</summary>
    public AnalysisArea Area { get; set; }
    /// <summary>Gets or sets the subject value.</summary>
    public string Subject { get; set; } = string.Empty;
    /// <summary>Gets or sets the authentic data value.</summary>
    public bool AuthenticData { get; set; }
    /// <summary>Gets or sets the ds authentic data value.</summary>
    public bool DsAuthenticData { get; set; }
    /// <summary>Gets or sets the ds match value.</summary>
    public bool DsMatch { get; set; }
    /// <summary>Gets or sets the chain valid value.</summary>
    public bool ChainValid { get; set; }
    /// <summary>Evidence-backed DNSSEC state.</summary>
    public DnssecValidationStatus ValidationStatus { get; set; }
    /// <summary>Closest enclosing signed zone evaluated for the subject.</summary>
    public string ValidatedZone { get; set; } = string.Empty;
    /// <summary>DS records of the validated zone at its parent, which name the key-signing keys in use.</summary>
    public IReadOnlyList<string> DsRecords { get; set; } = System.Array.Empty<string>();
    /// <summary>Whether the DS lookup was answered, so that an empty list means that there are no records.</summary>
    public bool DsRecordsRead { get; set; }
    /// <summary>DNSSEC data of each authoritative name server of the zone.</summary>
    public IReadOnlyList<DnssecNameServerResult> NameServers { get; set; } = System.Array.Empty<DnssecNameServerResult>();
    /// <summary>CDS records, which tell the parent zone which DS records to publish.</summary>
    public IReadOnlyList<string> CdsRecords { get; set; } = System.Array.Empty<string>();
    /// <summary>Extra NSEC3 hash iterations, or null when the zone does not announce NSEC3 parameters.</summary>
    public int? Nsec3Iterations { get; set; }
    /// <summary>Evidence method used to classify the result.</summary>
    public string ValidationMethod { get; set; } = string.Empty;
    /// <summary>Gets or sets the root anchor expiration value.</summary>
    public System.DateTimeOffset? RootAnchorExpiration { get; set; }
    /// <summary>Gets or sets the assessments value.</summary>
    public IReadOnlyList<Assessment> Assessments { get; set; } = System.Array.Empty<Assessment>();
    /// <summary>Gets or sets the status value.</summary>
    public string Status { get; set; } = string.Empty;
    /// <summary>Gets or sets the warning count value.</summary>
    public int WarningCount { get; set; }
    /// <summary>Gets or sets the error count value.</summary>
    public int ErrorCount { get; set; }
    /// <summary>Gets or sets the summary value.</summary>
    public string Summary { get; set; } = string.Empty;
    /// <summary>Gets or sets the recommendations value.</summary>
    public IReadOnlyList<RecommendationAdvice> Recommendations { get; set; } = System.Array.Empty<RecommendationAdvice>();
    /// <summary>Gets or sets the positives value.</summary>
    public IReadOnlyList<RecommendationAdvice> Positives { get; set; } = System.Array.Empty<RecommendationAdvice>();
    /// <summary>Gets or sets the references value.</summary>
    public IReadOnlyList<string> References { get; set; } = System.Array.Empty<string>();
    /// <summary>Gets or sets the raw value.</summary>
    public DnsSecAnalysis Raw { get; set; } = new DnsSecAnalysis();
}
