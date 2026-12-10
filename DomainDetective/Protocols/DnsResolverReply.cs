using System;
using System.Collections.Generic;
using DnsClientX;

namespace DomainDetective;

/// <summary>One resolver's reply to one record type, as judged by <see cref="DnsResolverAssessmentAnalysis"/>.</summary>
public sealed class DnsResolverReply
{
    /// <summary>Readable resolver name, such as "Quad9 (9.9.9.9)".</summary>
    public string Resolver { get; set; } = string.Empty;

    /// <summary>The endpoint as configured, such as "udp@9.9.9.9:53". DoH endpoints keep only the scheme and host.</summary>
    public string Endpoint { get; set; } = string.Empty;

    /// <summary>The public provider that publishes the endpoint, when it is a known one.</summary>
    public DnsEndpoint? Provider { get; set; }

    /// <summary>Record type that was queried.</summary>
    public DnsRecordType RecordType { get; set; }

    /// <summary>True when the resolver returned a DNS message.</summary>
    public bool Received { get; set; }

    /// <summary>DNS response code, when a reply was received.</summary>
    public DnsResponseCode? ResponseCode { get; set; }

    /// <summary>Values of the answer records of the queried type.</summary>
    public IReadOnlyList<string> Answers { get; set; } = Array.Empty<string>();

    /// <summary>True when the resolver set the AD (authenticated data) bit.</summary>
    public bool AuthenticData { get; set; }

    /// <summary>Extended DNS Errors carried by the reply (RFC 8914).</summary>
    public IReadOnlyList<ExtendedDnsErrorInfo> ExtendedDnsErrors { get; set; } = Array.Empty<ExtendedDnsErrorInfo>();

    /// <summary>Transport that carried the final reply, such as "UDP", "UDP → TCP" or "DoH".</summary>
    public string Transport { get; set; } = string.Empty;

    /// <summary>Size of the final DNS message in bytes, when known.</summary>
    public int? WireBytes { get; set; }

    /// <summary>Time to the reply in milliseconds.</summary>
    public double ElapsedMs { get; set; }

    /// <summary>The problem found with this reply, or null when the reply is as expected.</summary>
    public string? Problem { get; set; }

    /// <summary>The finding code for <see cref="Problem"/>.</summary>
    public string? ProblemCode { get; set; }

    /// <summary>Severity of <see cref="Problem"/>.</summary>
    public AssessmentSeverity? ProblemSeverity { get; set; }

    /// <summary>True when the resolver refused the name by policy (blocked, censored, filtered or prohibited).</summary>
    public bool IsBlocked => ProblemCode == DnsResolverCodes.PolicyBlocked;
}
