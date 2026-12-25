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
        // Covers the names platforms use for the same key type: ECC, ECDSA and ecPublicKey.
        bool ellipticCurve = algorithm == EllipticCurveOid || algorithm.IndexOf("EC", StringComparison.OrdinalIgnoreCase) >= 0;
        return keySize < (ellipticCurve ? 256 : 2048);
    }

    /// <summary>Whether the key of <paramref name="certificate"/>, whose size is already known, is weak.</summary>
    internal static bool IsWeak(X509Certificate2? certificate, int keySize) {
        var oid = certificate?.PublicKey?.Oid;
        return IsWeak(oid?.Value ?? oid?.FriendlyName, keySize);
    }
}
