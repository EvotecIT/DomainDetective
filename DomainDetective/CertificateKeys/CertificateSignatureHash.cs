namespace DomainDetective;

/// <summary>Hash algorithm used by the issuer's signature on a certificate.</summary>
public enum CertificateSignatureHash {
    /// <summary>The signature algorithm is not recognised.</summary>
    Unknown,
    /// <summary>MD2.</summary>
    Md2,
    /// <summary>MD5.</summary>
    Md5,
    /// <summary>SHA-1.</summary>
    Sha1,
    /// <summary>SHA-224.</summary>
    Sha224,
    /// <summary>SHA-256.</summary>
    Sha256,
    /// <summary>SHA-384.</summary>
    Sha384,
    /// <summary>SHA-512.</summary>
    Sha512,
    /// <summary>The algorithm hashes internally (Ed25519, Ed448).</summary>
    Intrinsic
}
