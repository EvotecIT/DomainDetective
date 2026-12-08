using System;

namespace DomainDetective;

/// <summary>Key and signature of one certificate in a chain, from the server certificate (index 0) up to the root.</summary>
public sealed class CertificateChainKey {
    /// <summary>Gets the position in the chain; 0 is the server certificate.</summary>
    public int Index { get; init; }

    /// <summary>Gets the role of the certificate in the chain.</summary>
    public CertificateChainRole Role { get; init; }

    /// <summary>Gets a readable name for the certificate (common name, or the subject).</summary>
    public string Name { get; init; } = string.Empty;

    /// <summary>Gets the certificate subject.</summary>
    public string Subject { get; init; } = string.Empty;

    /// <summary>Gets the certificate issuer.</summary>
    public string Issuer { get; init; } = string.Empty;

    /// <summary>Gets the certificate thumbprint.</summary>
    public string Thumbprint { get; init; } = string.Empty;

    /// <summary>Gets the certificate expiry in UTC.</summary>
    public DateTime NotAfterUtc { get; init; }

    /// <summary>Gets the public key.</summary>
    public CertificateKeyDescription Key { get; init; } = new();

    /// <summary>Gets the issuer's signature algorithm name, such as <c>sha256ECDSA</c>.</summary>
    public string SignatureAlgorithm { get; init; } = string.Empty;

    /// <summary>Gets the hash used by the issuer's signature.</summary>
    public CertificateSignatureHash SignatureHash { get; init; }

    /// <summary>Gets the signature hash as it is usually written, such as <c>SHA-256</c>.</summary>
    public string SignatureHashName => SignatureHash switch {
        CertificateSignatureHash.Md2 => "MD2",
        CertificateSignatureHash.Md5 => "MD5",
        CertificateSignatureHash.Sha1 => "SHA-1",
        CertificateSignatureHash.Sha224 => "SHA-224",
        CertificateSignatureHash.Sha256 => "SHA-256",
        CertificateSignatureHash.Sha384 => "SHA-384",
        CertificateSignatureHash.Sha512 => "SHA-512",
        CertificateSignatureHash.Intrinsic => "built in (EdDSA)",
        _ => string.IsNullOrEmpty(SignatureAlgorithm) ? "Unknown" : SignatureAlgorithm
    };

    /// <summary>Gets a value indicating whether the certificate is a CA (intermediate or root).</summary>
    public bool IsCertificateAuthority => Role != CertificateChainRole.Leaf;

    /// <summary>
    /// Gets a value indicating whether a non-root certificate is signed with MD2, MD5 or SHA-1.
    /// A root's own signature is not checked by clients, so it is never flagged.
    /// </summary>
    public bool WeakSignatureHash => Role != CertificateChainRole.Root &&
        SignatureHash is CertificateSignatureHash.Md2 or CertificateSignatureHash.Md5 or CertificateSignatureHash.Sha1;

    /// <inheritdoc />
    public override string ToString() => Role + " " + Name + ": " + Key.DisplayName + ", " + SignatureHashName;
}
