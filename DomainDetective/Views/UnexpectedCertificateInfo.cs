using System;

namespace DomainDetective.Views;

/// <summary>A certificate whose issuer does not fit the policy, as shown in reports.</summary>
public sealed class UnexpectedCertificateInfo {
    /// <summary>Name the certificate is issued for.</summary>
    public string Name { get; set; } = string.Empty;
    /// <summary>Issuing authority.</summary>
    public string Issuer { get; set; } = string.Empty;
    /// <summary>Why the certificate stands out.</summary>
    public string Reason { get; set; } = string.Empty;
    /// <summary>When the certificate was issued, in UTC.</summary>
    public DateTime? Issued { get; set; }
    /// <summary>When the certificate expires, in UTC.</summary>
    public DateTime? Expires { get; set; }
}
