namespace DomainDetective.Views;

/// <summary>One certificate in a chain, as shown in reports.</summary>
public sealed class CertificateChainEntryInfo {
    /// <summary>Gets or sets the position in the chain; 0 is the server certificate.</summary>
    public int Position { get; set; }
    /// <summary>Gets or sets the role: Leaf, Intermediate or Root.</summary>
    public string Role { get; set; } = string.Empty;
    /// <summary>Gets or sets the certificate name.</summary>
    public string Name { get; set; } = string.Empty;
    /// <summary>Gets or sets the key, such as <c>EC P-256</c> or <c>RSA 2048</c>.</summary>
    public string Key { get; set; } = string.Empty;
    /// <summary>Gets or sets the signature hash, such as <c>SHA-256</c>.</summary>
    public string Signature { get; set; } = string.Empty;
    /// <summary>Gets or sets the certificate expiry in UTC.</summary>
    public System.DateTime Expires { get; set; }
    /// <summary>Gets or sets the SHA-1 thumbprint.</summary>
    public string Thumbprint { get; set; } = string.Empty;
    /// <summary>Gets or sets whether this is a CA certificate with an EC P-256 key in a publicly trusted chain.</summary>
    public bool IsP256CaKey { get; set; }
    /// <summary>Gets or sets what is wrong with this certificate, if anything.</summary>
    public string? Concern { get; set; }
}
