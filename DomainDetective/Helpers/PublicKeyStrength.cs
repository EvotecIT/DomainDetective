using System;
using System.Security.Cryptography.X509Certificates;

namespace DomainDetective.Helpers;

/// <summary>Judges the size of a public key by its algorithm: a 256-bit elliptic curve key is strong, a 1024-bit RSA key is not.</summary>
internal static class PublicKeyStrength {
    private const string EllipticCurveOid = "1.2.840.10045.2.1";

    /// <summary>Whether a key of this algorithm and size is weak. An unknown size is not called weak.</summary>
    internal static bool IsWeak(string? keyAlgorithm, int keySize) {
        if (keySize <= 0) {
            return false;
        }
        string algorithm = keyAlgorithm ?? string.Empty;
        if (algorithm.StartsWith("Ed", StringComparison.OrdinalIgnoreCase) || algorithm is "1.3.101.112" or "1.3.101.113") {
            return false; // Ed25519 and Ed448 have a fixed strength.
        }
        // Covers the names platforms use for the same key type: ECC, ECDSA and ecPublicKey.
        bool ellipticCurve = algorithm == EllipticCurveOid || algorithm.IndexOf("EC", StringComparison.OrdinalIgnoreCase) >= 0;
        return keySize < (ellipticCurve ? 256 : 2048);
    }

    /// <summary>
    /// Whether the key of <paramref name="certificate"/> is weak. Reads the encoded key, so the answer does not depend on which curves the platform can load.
    /// </summary>
    internal static bool IsWeak(X509Certificate2? certificate) {
        if (certificate == null) {
            return false;
        }
        var key = CertificateKeyDescription.FromCertificate(certificate);
        // The size rules are for RSA, DSA and elliptic curves; Ed25519, Ed448 and post-quantum keys have a fixed strength.
        return key.Family is CertificateKeyFamily.Rsa or CertificateKeyFamily.Dsa or CertificateKeyFamily.EllipticCurve &&
            IsWeak(key.AlgorithmOid, key.KeySizeBits);
    }
}
