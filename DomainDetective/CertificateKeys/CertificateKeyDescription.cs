using System;
using System.Globalization;
using System.Security.Cryptography.X509Certificates;
using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.Asn1.X9;

namespace DomainDetective;

/// <summary>
/// Describes a certificate's public key by family, named curve and size, read from the encoded key so keys the
/// local platform cannot load are still described.
/// </summary>
public sealed class CertificateKeyDescription {
    private const string RsaOid = "1.2.840.113549.1.1.1";
    private const string RsaPssOid = "1.2.840.113549.1.1.10";
    private const string DsaOid = "1.2.840.10040.4.1";
    private const string EcPublicKeyOid = "1.2.840.10045.2.1";
    private const string Ed25519Oid = "1.3.101.112";
    private const string Ed448Oid = "1.3.101.113";

    /// <summary>Gets the key family.</summary>
    public CertificateKeyFamily Family { get; init; }

    /// <summary>Gets the public key algorithm OID.</summary>
    public string AlgorithmOid { get; init; } = string.Empty;

    /// <summary>Gets the named curve, such as P-256 or Ed25519, for curve keys.</summary>
    public string? CurveName { get; init; }

    /// <summary>Gets the named curve OID for elliptic curve keys.</summary>
    public string? CurveOid { get; init; }

    /// <summary>Gets the key size in bits (RSA modulus, DSA prime or curve size), or 0 when unknown.</summary>
    public int KeySizeBits { get; init; }

    /// <summary>Gets a value indicating whether the key is a post-quantum signature key (ML-DSA or SLH-DSA). Classical RSA, EC and EdDSA keys return false.</summary>
    public bool IsPostQuantum => Family == CertificateKeyFamily.PostQuantum;

    /// <summary>Gets a value indicating whether the key is an elliptic curve key on NIST P-256 (secp256r1).</summary>
    public bool IsP256 => Family == CertificateKeyFamily.EllipticCurve && CurveOid == "1.2.840.10045.3.1.7";

    /// <summary>Gets a short label such as <c>RSA 2048</c>, <c>EC P-256</c> or <c>Ed25519</c>.</summary>
    public string DisplayName {
        get {
            string size = KeySizeBits > 0 ? KeySizeBits.ToString(CultureInfo.InvariantCulture) : "?";
            return Family switch {
                CertificateKeyFamily.Rsa => "RSA " + size,
                CertificateKeyFamily.Dsa => "DSA " + size,
                CertificateKeyFamily.EllipticCurve => "EC " + (CurveName ?? CurveOid ?? "unknown curve"),
                CertificateKeyFamily.EdwardsCurve => CurveName ?? "EdDSA",
                CertificateKeyFamily.PostQuantum => CurveName ?? AlgorithmOid,
                _ => string.IsNullOrEmpty(AlgorithmOid) ? "Unknown" : AlgorithmOid
            };
        }
    }

    /// <inheritdoc />
    public override string ToString() => DisplayName;

    /// <summary>Describes the public key of a certificate.</summary>
    /// <param name="certificate">Certificate to inspect.</param>
    public static CertificateKeyDescription FromCertificate(X509Certificate2 certificate) {
        if (certificate == null) throw new ArgumentNullException(nameof(certificate));
        string oid = certificate.PublicKey.Oid?.Value ?? string.Empty;
        byte[]? parameters = certificate.PublicKey.EncodedParameters?.RawData;
        byte[]? key = certificate.PublicKey.EncodedKeyValue?.RawData;
        try {
            switch (oid) {
                case RsaOid:
                case RsaPssOid:
                    return new CertificateKeyDescription {
                        Family = CertificateKeyFamily.Rsa,
                        AlgorithmOid = oid,
                        KeySizeBits = key == null ? 0 : RsaPublicKeyStructure.GetInstance(Asn1Object.FromByteArray(key)).Modulus.BitLength
                    };
                case DsaOid:
                    return new CertificateKeyDescription {
                        Family = CertificateKeyFamily.Dsa,
                        AlgorithmOid = oid,
                        KeySizeBits = IsAbsent(parameters) ? 0 : DsaParameter.GetInstance(Asn1Object.FromByteArray(parameters)).P.BitLength
                    };
                case EcPublicKeyOid:
                    string? curveOid = IsAbsent(parameters) ? null : (Asn1Object.FromByteArray(parameters) as DerObjectIdentifier)?.Id;
                    (string? curveName, int curveBits) = NamedCurve(curveOid);
                    return new CertificateKeyDescription {
                        Family = CertificateKeyFamily.EllipticCurve,
                        AlgorithmOid = oid,
                        CurveOid = curveOid,
                        CurveName = curveName,
                        KeySizeBits = curveBits > 0 || IsAbsent(parameters) ? curveBits : CurveSize(curveOid, parameters!)
                    };
                case Ed25519Oid:
                    return new CertificateKeyDescription { Family = CertificateKeyFamily.EdwardsCurve, AlgorithmOid = oid, CurveName = "Ed25519", KeySizeBits = 256 };
                case Ed448Oid:
                    return new CertificateKeyDescription { Family = CertificateKeyFamily.EdwardsCurve, AlgorithmOid = oid, CurveName = "Ed448", KeySizeBits = 456 };
            }
        } catch (Exception ex) when (ex is ArgumentException or ArithmeticException or InvalidCastException or System.IO.IOException) {
            // A malformed key still reports its family.
        }
        if (PostQuantumAlgorithm(oid) is { } pq) {
            return new CertificateKeyDescription { Family = CertificateKeyFamily.PostQuantum, AlgorithmOid = oid, CurveName = pq };
        }
        return new CertificateKeyDescription { Family = FamilyFromOid(oid), AlgorithmOid = oid };
    }

    // NIST CSOR signature arc: ML-DSA (FIPS 204) is .17-.19, SLH-DSA (FIPS 205) is .20-.31.
    private static string? PostQuantumAlgorithm(string oid) => oid switch {
        "2.16.840.1.101.3.4.3.17" => "ML-DSA-44",
        "2.16.840.1.101.3.4.3.18" => "ML-DSA-65",
        "2.16.840.1.101.3.4.3.19" => "ML-DSA-87",
        _ when oid.StartsWith("2.16.840.1.101.3.4.3.", StringComparison.Ordinal) &&
               int.TryParse(oid.Substring(21), NumberStyles.None, CultureInfo.InvariantCulture, out int arc) &&
               arc >= 20 && arc <= 31 => "SLH-DSA",
        _ => null
    };

    private static bool IsAbsent(byte[]? parameters) =>
        parameters == null || parameters.Length == 0 || (parameters.Length == 2 && parameters[0] == 0x05 && parameters[1] == 0x00);

    private static CertificateKeyFamily FamilyFromOid(string oid) => oid switch {
        RsaOid or RsaPssOid => CertificateKeyFamily.Rsa,
        DsaOid => CertificateKeyFamily.Dsa,
        EcPublicKeyOid => CertificateKeyFamily.EllipticCurve,
        Ed25519Oid or Ed448Oid => CertificateKeyFamily.EdwardsCurve,
        _ => CertificateKeyFamily.Unknown
    };

    // Covers curves without a friendly name here, and certificates that spell out the curve instead of naming it.
    private static int CurveSize(string? curveOid, byte[] parameters) {
        var curve = curveOid != null
            ? ECNamedCurveTable.GetByOid(new DerObjectIdentifier(curveOid))
            : X9ECParameters.GetInstance(Asn1Object.FromByteArray(parameters));
        return curve?.Curve.FieldSize ?? 0;
    }

    private static (string? Name, int Bits) NamedCurve(string? oid) => oid switch {
        "1.2.840.10045.3.1.1" => ("P-192", 192),
        "1.3.132.0.33" => ("P-224", 224),
        "1.2.840.10045.3.1.7" => ("P-256", 256),
        "1.3.132.0.34" => ("P-384", 384),
        "1.3.132.0.35" => ("P-521", 521),
        "1.3.132.0.10" => ("secp256k1", 256),
        "1.3.36.3.3.2.8.1.1.7" => ("brainpoolP256r1", 256),
        "1.3.36.3.3.2.8.1.1.11" => ("brainpoolP384r1", 384),
        "1.3.36.3.3.2.8.1.1.13" => ("brainpoolP512r1", 512),
        _ => (null, 0)
    };
}
