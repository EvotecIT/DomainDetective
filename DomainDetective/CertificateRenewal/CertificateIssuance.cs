using System;

namespace DomainDetective;

/// <summary>One issued certificate, as certificate transparency records it, for renewal cadence analysis.</summary>
public sealed class CertificateIssuance {
    /// <summary>The name the certificate is issued for, usually its common name; issuances with the same name form one series.</summary>
    public string Name { get; set; } = string.Empty;

    /// <summary>Issuer distinguished name or display name.</summary>
    public string Issuer { get; set; } = string.Empty;

    /// <summary>Start of validity; the issuance date when present.</summary>
    public DateTimeOffset? NotBeforeUtc { get; set; }

    /// <summary>End of validity.</summary>
    public DateTimeOffset? NotAfterUtc { get; set; }

    /// <summary>When the certificate was first logged; the issuance date when <see cref="NotBeforeUtc"/> is missing.</summary>
    public DateTimeOffset? LoggedUtc { get; set; }

    /// <summary>The domain the issuance was found under, for grouping across a multi-domain run.</summary>
    public string? Domain { get; set; }

    internal DateTimeOffset? IssuedUtc => NotBeforeUtc ?? LoggedUtc;
}
