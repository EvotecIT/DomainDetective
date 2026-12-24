using System.Collections.Generic;
using System.Globalization;
using System.Linq;

namespace DomainDetective.Views;

public static partial class Converters {
    /// <summary>Executes the convert operation.</summary>
    public static DnsOverTlsSummary Convert(DnsOverTlsAnalysis analysis) {
        var endpoints = analysis.ServerResults?.Select(kv => new DnsOverTlsEndpointInfo {
            Key = kv.Key,
            NameServerHost = kv.Value.NameServerHost,
            ServerIp = kv.Value.ServerIp,
            Port = kv.Value.Port,
            Supported = kv.Value.Supported,
            Protocol = kv.Value.Protocol,
            CipherSuite = kv.Value.CipherSuite,
            HostnameMatch = kv.Value.HostnameMatch,
            CertificateValid = kv.Value.CertificateValid,
            ChainKeys = kv.Value.ChainKeys,
            Error = kv.Value.Error,
            Outcome = kv.Value.Outcome,
            FailureStage = kv.Value.FailureStage,
            Attempted = kv.Value.Attempted,
            TlsHandshakeSucceeded = kv.Value.TlsHandshakeSucceeded,
            DnsExchangeVerified = kv.Value.DnsExchangeVerified,
            ElapsedMilliseconds = kv.Value.ElapsedMilliseconds,
        }).ToList() ?? new List<DnsOverTlsEndpointInfo>();

        var total = endpoints.Count(e => e.Attempted);
        var supported = endpoints.Count(e => e.Supported);
        var mismatch = endpoints.Count(e => (e.TlsHandshakeSucceeded || e.Supported) && e.HostnameMatch == false);
        var invalidCert = endpoints.Count(e => (e.TlsHandshakeSucceeded || e.Supported) && e.CertificateValid == false);

        var assessments = analysis.Assessments ?? new List<Assessment>();
        var recs = RecommendationEngine.FromProblems(assessments);
        var positives = RecommendationEngine.FromPositives(assessments.Where(item => item.Code != DnsOverTlsCodes.NotSupported));
        Summarize(assessments, out var warnCount, out var errCount, out var status);

        return new DnsOverTlsSummary {
            Check = HealthCheckType.DNSOVERTLS,
            Area = AreaForKind(HealthCheckType.DNSOVERTLS),
            Subject = analysis.Subject,
            TotalChecked = total,
            PlannedEndpointCount = endpoints.Count,
            DiscoveredEndpointCount = analysis.DiscoveredEndpointCount,
            SupportedCount = supported,
            HostnameMismatchCount = mismatch,
            InvalidCertificateCount = invalidCert,
            CoverageComplete = analysis.CoverageComplete,
            DiscoveryErrors = analysis.DiscoveryErrors,
            Endpoints = endpoints,
            Assessments = assessments.ToArray(),
            Status = status,
            WarningCount = warnCount,
            ErrorCount = errCount,
            Summary = string.Format(CultureInfo.InvariantCulture, "attempted {0} of {1} planned ({2} discovered); supported {3}; mismatch {4}; invalid-cert {5}", total, endpoints.Count, analysis.DiscoveredEndpointCount, supported, mismatch, invalidCert),
            Recommendations = recs,
            Positives = positives,
            References = BuildReferences(System.Array.Empty<StandardReference>(), recs),
            Raw = analysis
        };
    }
}

/// <summary>Provides dns over tls summary functionality.</summary>
public sealed class DnsOverTlsSummary {
    /// <summary>Gets or sets the check value.</summary>
    public HealthCheckType Check { get; set; }
    /// <summary>Gets or sets the area value.</summary>
    public AnalysisArea Area { get; set; }
    /// <summary>Gets or sets the subject value.</summary>
    public string? Subject { get; set; }
    /// <summary>Gets or sets the total checked value.</summary>
    public int TotalChecked { get; set; }
    /// <summary>Gets or sets planned endpoint slots, including probes skipped by the budget.</summary>
    public int PlannedEndpointCount { get; set; }
    /// <summary>Gets or sets endpoints discovered before the scan cap.</summary>
    public int DiscoveredEndpointCount { get; set; }
    /// <summary>Gets or sets the supported count value.</summary>
    public int SupportedCount { get; set; }
    /// <summary>Gets or sets the hostname mismatch count value.</summary>
    public int HostnameMismatchCount { get; set; }
    /// <summary>Gets or sets the invalid certificate count value.</summary>
    public int InvalidCertificateCount { get; set; }
    /// <summary>Gets or sets whether all discovered endpoints supplied conclusive observations.</summary>
    public bool CoverageComplete { get; set; }
    /// <summary>Gets or sets nameserver/address discovery failures.</summary>
    public IReadOnlyDictionary<string, string> DiscoveryErrors { get; set; } = new Dictionary<string, string>();
    /// <summary>Gets or sets the endpoints value.</summary>
    public IReadOnlyList<DnsOverTlsEndpointInfo> Endpoints { get; set; } = null!;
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
    public DnsOverTlsAnalysis Raw { get; set; } = null!;
}

/// <summary>Provides dns over tls endpoint info functionality.</summary>
public sealed class DnsOverTlsEndpointInfo {
    /// <summary>Gets or sets the key value.</summary>
    public string Key { get; set; } = null!;
    /// <summary>Gets or sets the name server host value.</summary>
    public string NameServerHost { get; set; } = string.Empty;
    /// <summary>Gets or sets the server ip value.</summary>
    public string ServerIp { get; set; } = string.Empty;
    /// <summary>Gets or sets the port value.</summary>
    public int Port { get; set; }
    /// <summary>Gets or sets the supported value.</summary>
    public bool Supported { get; set; }
    /// <summary>Gets or sets the protocol value.</summary>
    public string? Protocol { get; set; }
    /// <summary>Gets or sets the cipher suite value.</summary>
    public string? CipherSuite { get; set; }
    /// <summary>Gets or sets the hostname match value.</summary>
    public bool? HostnameMatch { get; set; }
    /// <summary>Gets or sets the certificate valid value.</summary>
    public bool? CertificateValid { get; set; }
    /// <summary>Keys of the presented chain, server certificate first. Information only: the Chrome P-256 CA key verdict applies to HTTPS website certificates, not to this protocol.</summary>
    public string? ChainKeys { get; set; }
    /// <summary>Gets or sets the error value.</summary>
    public string? Error { get; set; }
    /// <summary>Gets or sets the structured outcome.</summary>
    public DnsOverTlsProbeOutcome Outcome { get; set; }
    /// <summary>Gets or sets the failure stage.</summary>
    public string? FailureStage { get; set; }
    /// <summary>Gets or sets whether the probe entered its transport.</summary>
    public bool Attempted { get; set; }
    /// <summary>Gets or sets whether TLS negotiation completed.</summary>
    public bool TlsHandshakeSucceeded { get; set; }
    /// <summary>Gets or sets whether a correlated DNS exchange completed.</summary>
    public bool DnsExchangeVerified { get; set; }
    /// <summary>Gets or sets elapsed time including cleanup.</summary>
    public long ElapsedMilliseconds { get; set; }
}
