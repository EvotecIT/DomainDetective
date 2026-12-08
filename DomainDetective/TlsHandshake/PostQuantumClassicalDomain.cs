namespace DomainDetective;

/// <summary>A domain whose endpoint uses classical key exchange, with the short reason, such as "X25519" or "TLS 1.2 only".</summary>
public sealed class PostQuantumClassicalDomain {
    /// <summary>Gets or sets the domain.</summary>
    public string Domain { get; set; } = string.Empty;

    /// <summary>Gets or sets the short reason.</summary>
    public string Reason { get; set; } = string.Empty;
}
