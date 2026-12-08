namespace DomainDetective.Views;

/// <summary>One certificate series and how it is renewed, as shown in reports.</summary>
public sealed class CertificateRenewalEntryInfo {
    /// <summary>Gets or sets the name the certificates are issued for.</summary>
    public string Name { get; set; } = string.Empty;
    /// <summary>Gets or sets how the series is renewed.</summary>
    public CertificateRenewalCadence Verdict { get; set; }
    /// <summary>Gets or sets the issuer organisation of the newest certificate.</summary>
    public string Issuer { get; set; } = string.Empty;
    /// <summary>Gets or sets the observed pattern, such as "Renewed every 365 days, 32 days before expiry".</summary>
    public string Pattern { get; set; } = string.Empty;
    /// <summary>Gets or sets the expiry of the newest certificate in UTC.</summary>
    public System.DateTime? NextExpiry { get; set; }
}
