using System;
using System.Globalization;

namespace DomainDetective.Views;

/// <summary>The CA certificate with an EC P-256 key that puts a website under Chrome's distrust.</summary>
public sealed class ChromeP256CaInfo {
    /// <summary>Gets or sets the CA name.</summary>
    public string Name { get; set; } = string.Empty;
    /// <summary>Gets or sets the role: Intermediate or Root.</summary>
    public string Role { get; set; } = string.Empty;
    /// <summary>Gets or sets the key, such as <c>EC P-256</c>.</summary>
    public string Key { get; set; } = string.Empty;
    /// <summary>Gets or sets the SHA-1 thumbprint.</summary>
    public string Thumbprint { get; set; } = string.Empty;
    /// <summary>Gets or sets when the CA certificate expires (UTC).</summary>
    public DateTime NotAfter { get; set; }

    /// <summary>Short form for tables and grouping, such as "WE2 (EC P-256, intermediate)".</summary>
    public override string ToString() => $"{Name} ({Key}, {Role.ToLowerInvariant()})";

    /// <summary>Describes a CA certificate from the observed chain.</summary>
    public static ChromeP256CaInfo From(CertificateChainKey ca) {
        if (ca == null) throw new ArgumentNullException(nameof(ca));
        return new ChromeP256CaInfo {
            Name = ca.Name,
            Role = ca.Role == CertificateChainRole.Root ? "Root" : "Intermediate",
            Key = ca.Key.DisplayName,
            Thumbprint = ca.Thumbprint,
            NotAfter = ca.NotAfterUtc
        };
    }

    internal string Expires => NotAfter.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture);
}
