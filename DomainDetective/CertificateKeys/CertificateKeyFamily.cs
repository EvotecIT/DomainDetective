namespace DomainDetective;

/// <summary>Public key algorithm family of a certificate.</summary>
public enum CertificateKeyFamily {
    /// <summary>The algorithm is not recognised.</summary>
    Unknown,
    /// <summary>RSA, including keys marked for RSASSA-PSS.</summary>
    Rsa,
    /// <summary>Elliptic curve key (ECDSA or ECDH) on a named curve.</summary>
    EllipticCurve,
    /// <summary>Ed25519 or Ed448.</summary>
    EdwardsCurve,
    /// <summary>DSA.</summary>
    Dsa,
    /// <summary>Post-quantum signature key: ML-DSA (FIPS 204) or SLH-DSA (FIPS 205).</summary>
    PostQuantum
}
