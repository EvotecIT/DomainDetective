using System;
using System.Collections.Generic;

namespace DomainDetective;

/// <summary>Why a certificate stands out.</summary>
public enum UnexpectedCertificateReason {
    /// <summary>The CAA policy published today does not let this authority issue for the name.</summary>
    NotAllowedByCaa,
    /// <summary>The issuer is not one of the expected issuers that were given.</summary>
    IssuerNotExpected
}

/// <summary>
/// A valid certificate from certificate transparency whose issuer does not fit the policy of the domain. CAA is applied
/// when a certificate is issued, so one that is older than the policy can be legitimate.
/// </summary>
public sealed class UnexpectedCertificate {
    /// <summary>Name under the domain the issuer does not fit.</summary>
    public string Name { get; set; } = string.Empty;

    /// <summary>Why the certificate stands out.</summary>
    public UnexpectedCertificateReason Reason { get; set; }

    /// <summary>Issuing authority, such as "GoDaddy".</summary>
    public string Issuer { get; set; } = string.Empty;

    /// <summary>Issuer as written in the certificate.</summary>
    public string IssuerName { get; set; } = string.Empty;

    /// <summary>Issuers that would have been fine: those in the CAA policy, or the expected ones. Empty when the policy allows none.</summary>
    public IReadOnlyList<string> Allowed { get; set; } = Array.Empty<string>();

    /// <summary>Name that publishes the CAA policy; null when the reason is not CAA.</summary>
    public string? PolicyName { get; set; }

    /// <summary>When the certificate was first logged, or its validity started when the log time is not known.</summary>
    public DateTimeOffset? IssuedUtc { get; set; }

    /// <summary>When the certificate expires.</summary>
    public DateTimeOffset? NotAfterUtc { get; set; }

    /// <summary>Serial number, when the source reports one.</summary>
    public string SerialNumber { get; set; } = string.Empty;

    /// <summary>Ids of the entries at the certificate transparency source.</summary>
    public IReadOnlyList<string> EntryIds { get; set; } = Array.Empty<string>();
}
