using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Cryptography.X509Certificates;
using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Asn1.Pkcs;
using Org.BouncyCastle.Asn1.X509;

namespace DomainDetective;

/// <summary>Describes the key and signature hash of every certificate in a chain.</summary>
public static class CertificateChainKeyInspector {
    private const string EmbeddedSctOid = "1.3.6.1.4.1.11129.2.4.2";
    private const string RsaPssOid = "1.2.840.113549.1.1.10";

    /// <summary>Describes a chain given server certificate first.</summary>
    /// <param name="chain">Certificates, server certificate first.</param>
    public static List<CertificateChainKey> Describe(IReadOnlyList<X509Certificate2> chain) {
        if (chain == null) throw new ArgumentNullException(nameof(chain));
        var keys = new List<CertificateChainKey>(chain.Count);
        for (int index = 0; index < chain.Count; index++) {
            X509Certificate2 certificate = chain[index];
            // A disposed certificate has nothing left to describe; JSON writes it as null for the same reason.
            if (certificate == null || certificate.Handle == IntPtr.Zero) continue;
            keys.Add(new CertificateChainKey {
                Index = index,
                Role = RoleOf(certificate, index, chain.Count),
                Name = ReadableName(certificate),
                Subject = certificate.Subject,
                Issuer = certificate.Issuer,
                Thumbprint = certificate.Thumbprint ?? string.Empty,
                NotAfterUtc = certificate.NotAfter.ToUniversalTime(),
                Key = CertificateKeyDescription.FromCertificate(certificate),
                SignatureAlgorithm = certificate.SignatureAlgorithm?.FriendlyName ?? certificate.SignatureAlgorithm?.Value ?? string.Empty,
                SignatureHash = ReadSignatureHash(certificate)
            });
        }
        return keys;
    }

    /// <summary>The keys of a chain in one line, server certificate first, such as "RSA 2048 › EC P-256 › EC P-384".</summary>
    /// <param name="chain">Certificates, server certificate first.</param>
    public static string DescribeKeys(IReadOnlyList<X509Certificate2> chain) =>
        chain == null || chain.Count == 0 ? string.Empty : string.Join(" › ", Describe(chain).Select(static key => key.Key.DisplayName));

    /// <summary>
    /// Decides whether a chain ends in a publicly trusted root: the top certificate is a self-signed root present in the
    /// system trust store, and the server certificate carries embedded SCTs, which only publicly trusted CAs issue.
    /// Requiring both keeps an enterprise root pushed into the local store from being treated as public.
    /// </summary>
    /// <param name="chain">Certificates, server certificate first.</param>
    /// <returns><c>null</c> when the chain does not reach a self-signed root, so public trust is unknown.</returns>
    public static bool? ChainsToPublicRoot(IReadOnlyList<X509Certificate2> chain) {
        if (chain == null || chain.Count < 2) return null;
        X509Certificate2 root = chain[chain.Count - 1];
        if (!IsSelfSigned(root)) return null;
        return HasEmbeddedScts(chain[0]) && IsInSystemTrustStore(root);
    }

    /// <summary>
    /// Describes what is wrong with one certificate in a chain, or returns <c>null</c> when nothing is.
    /// A P-256 CA key is only a concern when the chain ends in a publicly trusted root.
    /// </summary>
    /// <param name="key">Certificate in the chain.</param>
    /// <param name="chainsToPublicRoot">Whether the chain ends in a publicly trusted root.</param>
    public static string? DescribeConcern(CertificateChainKey key, bool? chainsToPublicRoot) {
        if (key == null) throw new ArgumentNullException(nameof(key));
        var concerns = new List<string>(2);
        if (IsPublicP256CaKey(key, chainsToPublicRoot)) {
            concerns.Add("P-256 CA key: distrusted in Chrome from " + ChromeP256Exposure.DistrustDateText);
        }
        if (key.WeakSignatureHash) {
            concerns.Add(key.SignatureHashName + " signature");
        }
        return concerns.Count == 0 ? null : string.Join("; ", concerns);
    }

    /// <summary>Whether a certificate is an intermediate or root with a P-256 key in a publicly trusted chain.</summary>
    /// <param name="key">Certificate in the chain.</param>
    /// <param name="chainsToPublicRoot">Whether the chain ends in a publicly trusted root.</param>
    public static bool IsPublicP256CaKey(CertificateChainKey key, bool? chainsToPublicRoot) =>
        key != null && key.IsCertificateAuthority && key.Key.IsP256 && chainsToPublicRoot == true;

    /// <summary>Gets the hash used by a certificate's signature algorithm.</summary>
    /// <param name="certificate">Certificate to inspect.</param>
    public static CertificateSignatureHash ReadSignatureHash(X509Certificate2 certificate) {
        if (certificate == null) throw new ArgumentNullException(nameof(certificate));
        string oid = certificate.SignatureAlgorithm?.Value ?? string.Empty;
        if (oid == RsaPssOid) {
            try {
                var structure = X509CertificateStructure.GetInstance(Asn1Object.FromByteArray(certificate.RawData));
                Asn1Encodable? parameters = structure.SignatureAlgorithm.Parameters;
                // RFC 4055: absent hash parameters mean SHA-1.
                string hashOid = parameters == null ? "1.3.14.3.2.26" : RsassaPssParameters.GetInstance(parameters).HashAlgorithm.Algorithm.Id;
                return HashFromDigestOid(hashOid);
            } catch (Exception ex) when (ex is ArgumentException or InvalidCastException or System.IO.IOException) {
                return CertificateSignatureHash.Unknown;
            }
        }
        return oid switch {
            "1.2.840.113549.1.1.2" => CertificateSignatureHash.Md2,
            "1.2.840.113549.1.1.4" => CertificateSignatureHash.Md5,
            "1.2.840.113549.1.1.5" or "1.2.840.10040.4.3" or "1.2.840.10045.4.1" or "1.3.14.3.2.29" => CertificateSignatureHash.Sha1,
            "1.2.840.113549.1.1.14" or "1.2.840.10045.4.3.1" or "2.16.840.1.101.3.4.3.1" => CertificateSignatureHash.Sha224,
            "1.2.840.113549.1.1.11" or "1.2.840.10045.4.3.2" or "2.16.840.1.101.3.4.3.2" => CertificateSignatureHash.Sha256,
            "1.2.840.113549.1.1.12" or "1.2.840.10045.4.3.3" => CertificateSignatureHash.Sha384,
            "1.2.840.113549.1.1.13" or "1.2.840.10045.4.3.4" => CertificateSignatureHash.Sha512,
            "1.3.101.112" or "1.3.101.113" => CertificateSignatureHash.Intrinsic,
            _ => CertificateSignatureHash.Unknown
        };
    }

    private static CertificateSignatureHash HashFromDigestOid(string oid) => oid switch {
        "1.3.14.3.2.26" => CertificateSignatureHash.Sha1,
        "2.16.840.1.101.3.4.2.4" => CertificateSignatureHash.Sha224,
        "2.16.840.1.101.3.4.2.1" => CertificateSignatureHash.Sha256,
        "2.16.840.1.101.3.4.2.2" => CertificateSignatureHash.Sha384,
        "2.16.840.1.101.3.4.2.3" => CertificateSignatureHash.Sha512,
        _ => CertificateSignatureHash.Unknown
    };

    private static CertificateChainRole RoleOf(X509Certificate2 certificate, int index, int count) {
        if (index == 0) return CertificateChainRole.Leaf;
        return index == count - 1 && IsSelfSigned(certificate) ? CertificateChainRole.Root : CertificateChainRole.Intermediate;
    }

    private static bool IsSelfIssued(X509Certificate2 certificate) =>
        certificate.SubjectName.RawData.SequenceEqual(certificate.IssuerName.RawData);

    /// <summary>
    /// Self-issued and signed with its own key. A rollover CA has the same subject and issuer but is signed by the
    /// previous key, which its authority key identifier names; a root either omits that identifier or repeats its own.
    /// </summary>
    internal static bool IsSelfSigned(X509Certificate2 certificate) => IsIssuedBy(certificate, certificate);

    /// <summary>Whether the issuer name, and the key identifiers when both certificates have them, point to this issuer.</summary>
    internal static bool IsIssuedBy(X509Certificate2 certificate, X509Certificate2 issuer) {
        if (!issuer.SubjectName.RawData.SequenceEqual(certificate.IssuerName.RawData)) return false;
        byte[]? authorityKeyId = null;
        string? subjectKeyId = issuer.Extensions.OfType<X509SubjectKeyIdentifierExtension>().FirstOrDefault()?.SubjectKeyIdentifier;
        foreach (System.Security.Cryptography.X509Certificates.X509Extension extension in certificate.Extensions) {
            if (extension.Oid?.Value == "2.5.29.35") {
                try {
                    authorityKeyId = AuthorityKeyIdentifier.GetInstance(Asn1Object.FromByteArray(extension.RawData)).KeyIdentifier?.GetOctets();
                } catch (Exception ex) when (ex is ArgumentException or InvalidCastException or System.IO.IOException) {
                    authorityKeyId = null;
                }
            }
        }
        if (authorityKeyId == null || authorityKeyId.Length == 0 || string.IsNullOrEmpty(subjectKeyId)) return true;
        return string.Equals(BitConverter.ToString(authorityKeyId).Replace("-", string.Empty), subjectKeyId, StringComparison.OrdinalIgnoreCase);
    }

    private static bool HasEmbeddedScts(X509Certificate2 certificate) =>
        certificate.Extensions.Cast<System.Security.Cryptography.X509Certificates.X509Extension>().Any(extension => extension.Oid?.Value == EmbeddedSctOid);

    /// <summary>
    /// Whether a self-signed root is in the system trust store: the trusted root stores of the current user and the
    /// machine, and on Windows also the third-party root store that root auto-update fills.
    /// </summary>
    /// <param name="root">Root certificate.</param>
    public static bool IsInSystemTrustStore(X509Certificate2 root) {
        if (root == null) throw new ArgumentNullException(nameof(root));
        return IsSelfIssued(root) && AnyTrustedRoot(roots => roots.Find(X509FindType.FindByThumbprint, root.Thumbprint, false).Count > 0);
    }

    /// <summary>Whether the system trust store holds a root with the name and key of this certificate, which may be cross-signed.</summary>
    internal static bool HasTrustedRootFor(X509Certificate2 certificate) =>
        AnyTrustedRoot(roots => roots.Cast<X509Certificate2>().Any(root => root.SubjectName.RawData.SequenceEqual(certificate.SubjectName.RawData)
            && root.GetPublicKey().SequenceEqual(certificate.GetPublicKey())));

    private static bool AnyTrustedRoot(Func<X509Certificate2Collection, bool> matches) {
        foreach ((StoreName name, StoreLocation location) in new[] {
            (StoreName.Root, StoreLocation.CurrentUser),
            (StoreName.Root, StoreLocation.LocalMachine),
            (StoreName.AuthRoot, StoreLocation.LocalMachine)
        }) {
            try {
                using var store = new X509Store(name, location);
                store.Open(OpenFlags.ReadOnly | OpenFlags.OpenExistingOnly);
                if (matches(store.Certificates)) {
                    return true;
                }
            } catch (Exception ex) when (ex is System.Security.Cryptography.CryptographicException or PlatformNotSupportedException) {
                // A store that cannot be opened on this platform holds no evidence.
            }
        }
        return false;
    }

    private static string ReadableName(X509Certificate2 certificate) {
        string name = certificate.GetNameInfo(X509NameType.SimpleName, false);
        return string.IsNullOrWhiteSpace(name) ? certificate.Subject : name;
    }
}
