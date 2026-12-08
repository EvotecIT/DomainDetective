using System.Globalization;

namespace DomainDetective;

/// <summary>
/// TLS key exchange groups from the IANA TLS Supported Groups registry, as reported by the post-quantum key exchange probe.
/// </summary>
public static class TlsNamedGroups {
    /// <summary>NIST P-256 (secp256r1).</summary>
    public const int Secp256r1 = 0x0017;
    /// <summary>NIST P-384 (secp384r1).</summary>
    public const int Secp384r1 = 0x0018;
    /// <summary>NIST P-521 (secp521r1).</summary>
    public const int Secp521r1 = 0x0019;
    /// <summary>X25519.</summary>
    public const int X25519 = 0x001D;
    /// <summary>X448.</summary>
    public const int X448 = 0x001E;
    /// <summary>Finite-field Diffie-Hellman, 2048-bit group (RFC 7919).</summary>
    public const int Ffdhe2048 = 0x0100;
    /// <summary>Finite-field Diffie-Hellman, 3072-bit group (RFC 7919).</summary>
    public const int Ffdhe3072 = 0x0101;
    /// <summary>Pure ML-KEM-512.</summary>
    public const int MlKem512 = 0x0200;
    /// <summary>Pure ML-KEM-768.</summary>
    public const int MlKem768 = 0x0201;
    /// <summary>Pure ML-KEM-1024.</summary>
    public const int MlKem1024 = 0x0202;
    /// <summary>Hybrid NIST P-256 with ML-KEM-768.</summary>
    public const int SecP256r1MlKem768 = 0x11EB;
    /// <summary>Hybrid X25519 with ML-KEM-768, the post-quantum group browsers offer by default.</summary>
    public const int X25519MlKem768 = 0x11EC;
    /// <summary>Hybrid NIST P-384 with ML-KEM-1024.</summary>
    public const int SecP384r1MlKem1024 = 0x11ED;
    /// <summary>Pre-standard hybrid X25519 with Kyber768 (draft 00), retired by browsers in favour of <see cref="X25519MlKem768"/>.</summary>
    public const int X25519Kyber768Draft00 = 0x6399;

    /// <summary>Returns the registry name of a group, such as <c>X25519MLKEM768</c>, or its hexadecimal code when unknown.</summary>
    /// <param name="group">Group code point.</param>
    public static string Name(int group) => group switch {
        Secp256r1 => "secp256r1",
        Secp384r1 => "secp384r1",
        Secp521r1 => "secp521r1",
        X25519 => "X25519",
        X448 => "X448",
        Ffdhe2048 => "ffdhe2048",
        Ffdhe3072 => "ffdhe3072",
        0x0102 => "ffdhe4096",
        0x0103 => "ffdhe6144",
        0x0104 => "ffdhe8192",
        MlKem512 => "MLKEM512",
        MlKem768 => "MLKEM768",
        MlKem1024 => "MLKEM1024",
        SecP256r1MlKem768 => "SecP256r1MLKEM768",
        X25519MlKem768 => "X25519MLKEM768",
        SecP384r1MlKem1024 => "SecP384r1MLKEM1024",
        X25519Kyber768Draft00 => "X25519Kyber768Draft00",
        _ => "0x" + group.ToString("X4", CultureInfo.InvariantCulture)
    };

    /// <summary>
    /// Returns the label reports use for a group name, matching certificate key names elsewhere: <c>P-256</c>, <c>P-384</c> and
    /// <c>P-521</c> for the NIST curves; other names, such as <c>X25519</c> or <c>DHE 2048-bit</c>, are returned unchanged.
    /// </summary>
    /// <param name="name">Group name as <see cref="Name"/> returns it.</param>
    public static string? Label(string? name) => name switch {
        "secp256r1" => "P-256",
        "secp384r1" => "P-384",
        "secp521r1" => "P-521",
        _ => name
    };

    /// <summary>Returns whether a group includes a post-quantum KEM (ML-KEM or the Kyber draft), alone or in a hybrid.</summary>
    /// <param name="group">Group code point.</param>
    public static bool IsPostQuantum(int group) =>
        group is MlKem512 or MlKem768 or MlKem1024 or SecP256r1MlKem768 or X25519MlKem768 or SecP384r1MlKem1024 or X25519Kyber768Draft00;
}
