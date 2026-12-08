namespace DomainDetective;

/// <summary>Role of a certificate in a chain.</summary>
public enum CertificateChainRole {
    /// <summary>The server (end-entity) certificate.</summary>
    Leaf,
    /// <summary>An intermediate CA certificate.</summary>
    Intermediate,
    /// <summary>The self-signed root at the top of the chain.</summary>
    Root
}
