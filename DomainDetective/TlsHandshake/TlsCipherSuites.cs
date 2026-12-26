using System;
using System.Collections.Generic;
using System.Linq;

namespace DomainDetective;

/// <summary>Cipher suites of the IANA registry that a public server can use, without those for pre-shared keys, Kerberos, SRP and DSS certificates.</summary>
internal static class TlsCipherSuites {
    private static readonly Dictionary<ushort, string> Names = new() {
        [0x0001] = "TLS_RSA_WITH_NULL_MD5",
        [0x0002] = "TLS_RSA_WITH_NULL_SHA",
        [0x0003] = "TLS_RSA_EXPORT_WITH_RC4_40_MD5",
        [0x0004] = "TLS_RSA_WITH_RC4_128_MD5",
        [0x0005] = "TLS_RSA_WITH_RC4_128_SHA",
        [0x0006] = "TLS_RSA_EXPORT_WITH_RC2_CBC_40_MD5",
        [0x0007] = "TLS_RSA_WITH_IDEA_CBC_SHA",
        [0x0008] = "TLS_RSA_EXPORT_WITH_DES40_CBC_SHA",
        [0x0009] = "TLS_RSA_WITH_DES_CBC_SHA",
        [0x000A] = "TLS_RSA_WITH_3DES_EDE_CBC_SHA",
        [0x0014] = "TLS_DHE_RSA_EXPORT_WITH_DES40_CBC_SHA",
        [0x0015] = "TLS_DHE_RSA_WITH_DES_CBC_SHA",
        [0x0016] = "TLS_DHE_RSA_WITH_3DES_EDE_CBC_SHA",
        [0x0017] = "TLS_DH_anon_EXPORT_WITH_RC4_40_MD5",
        [0x0018] = "TLS_DH_anon_WITH_RC4_128_MD5",
        [0x0019] = "TLS_DH_anon_EXPORT_WITH_DES40_CBC_SHA",
        [0x001A] = "TLS_DH_anon_WITH_DES_CBC_SHA",
        [0x001B] = "TLS_DH_anon_WITH_3DES_EDE_CBC_SHA",
        [0x002F] = "TLS_RSA_WITH_AES_128_CBC_SHA",
        [0x0033] = "TLS_DHE_RSA_WITH_AES_128_CBC_SHA",
        [0x0034] = "TLS_DH_anon_WITH_AES_128_CBC_SHA",
        [0x0035] = "TLS_RSA_WITH_AES_256_CBC_SHA",
        [0x0039] = "TLS_DHE_RSA_WITH_AES_256_CBC_SHA",
        [0x003A] = "TLS_DH_anon_WITH_AES_256_CBC_SHA",
        [0x003B] = "TLS_RSA_WITH_NULL_SHA256",
        [0x003C] = "TLS_RSA_WITH_AES_128_CBC_SHA256",
        [0x003D] = "TLS_RSA_WITH_AES_256_CBC_SHA256",
        [0x0041] = "TLS_RSA_WITH_CAMELLIA_128_CBC_SHA",
        [0x0045] = "TLS_DHE_RSA_WITH_CAMELLIA_128_CBC_SHA",
        [0x0046] = "TLS_DH_anon_WITH_CAMELLIA_128_CBC_SHA",
        [0x0067] = "TLS_DHE_RSA_WITH_AES_128_CBC_SHA256",
        [0x006B] = "TLS_DHE_RSA_WITH_AES_256_CBC_SHA256",
        [0x006C] = "TLS_DH_anon_WITH_AES_128_CBC_SHA256",
        [0x006D] = "TLS_DH_anon_WITH_AES_256_CBC_SHA256",
        [0x0084] = "TLS_RSA_WITH_CAMELLIA_256_CBC_SHA",
        [0x0088] = "TLS_DHE_RSA_WITH_CAMELLIA_256_CBC_SHA",
        [0x0089] = "TLS_DH_anon_WITH_CAMELLIA_256_CBC_SHA",
        [0x0096] = "TLS_RSA_WITH_SEED_CBC_SHA",
        [0x009A] = "TLS_DHE_RSA_WITH_SEED_CBC_SHA",
        [0x009B] = "TLS_DH_anon_WITH_SEED_CBC_SHA",
        [0x009C] = "TLS_RSA_WITH_AES_128_GCM_SHA256",
        [0x009D] = "TLS_RSA_WITH_AES_256_GCM_SHA384",
        [0x009E] = "TLS_DHE_RSA_WITH_AES_128_GCM_SHA256",
        [0x009F] = "TLS_DHE_RSA_WITH_AES_256_GCM_SHA384",
        [0x00A6] = "TLS_DH_anon_WITH_AES_128_GCM_SHA256",
        [0x00A7] = "TLS_DH_anon_WITH_AES_256_GCM_SHA384",
        [0x00BA] = "TLS_RSA_WITH_CAMELLIA_128_CBC_SHA256",
        [0x00BE] = "TLS_DHE_RSA_WITH_CAMELLIA_128_CBC_SHA256",
        [0x00BF] = "TLS_DH_anon_WITH_CAMELLIA_128_CBC_SHA256",
        [0x00C0] = "TLS_RSA_WITH_CAMELLIA_256_CBC_SHA256",
        [0x00C4] = "TLS_DHE_RSA_WITH_CAMELLIA_256_CBC_SHA256",
        [0x00C5] = "TLS_DH_anon_WITH_CAMELLIA_256_CBC_SHA256",
        [0x1301] = "TLS_AES_128_GCM_SHA256",
        [0x1302] = "TLS_AES_256_GCM_SHA384",
        [0x1303] = "TLS_CHACHA20_POLY1305_SHA256",
        [0x1304] = "TLS_AES_128_CCM_SHA256",
        [0x1305] = "TLS_AES_128_CCM_8_SHA256",
        [0xC001] = "TLS_ECDH_ECDSA_WITH_NULL_SHA",
        [0xC002] = "TLS_ECDH_ECDSA_WITH_RC4_128_SHA",
        [0xC003] = "TLS_ECDH_ECDSA_WITH_3DES_EDE_CBC_SHA",
        [0xC004] = "TLS_ECDH_ECDSA_WITH_AES_128_CBC_SHA",
        [0xC005] = "TLS_ECDH_ECDSA_WITH_AES_256_CBC_SHA",
        [0xC006] = "TLS_ECDHE_ECDSA_WITH_NULL_SHA",
        [0xC007] = "TLS_ECDHE_ECDSA_WITH_RC4_128_SHA",
        [0xC008] = "TLS_ECDHE_ECDSA_WITH_3DES_EDE_CBC_SHA",
        [0xC009] = "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA",
        [0xC00A] = "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA",
        [0xC00B] = "TLS_ECDH_RSA_WITH_NULL_SHA",
        [0xC00C] = "TLS_ECDH_RSA_WITH_RC4_128_SHA",
        [0xC00D] = "TLS_ECDH_RSA_WITH_3DES_EDE_CBC_SHA",
        [0xC00E] = "TLS_ECDH_RSA_WITH_AES_128_CBC_SHA",
        [0xC00F] = "TLS_ECDH_RSA_WITH_AES_256_CBC_SHA",
        [0xC010] = "TLS_ECDHE_RSA_WITH_NULL_SHA",
        [0xC011] = "TLS_ECDHE_RSA_WITH_RC4_128_SHA",
        [0xC012] = "TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA",
        [0xC013] = "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA",
        [0xC014] = "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA",
        [0xC015] = "TLS_ECDH_anon_WITH_NULL_SHA",
        [0xC016] = "TLS_ECDH_anon_WITH_RC4_128_SHA",
        [0xC017] = "TLS_ECDH_anon_WITH_3DES_EDE_CBC_SHA",
        [0xC018] = "TLS_ECDH_anon_WITH_AES_128_CBC_SHA",
        [0xC019] = "TLS_ECDH_anon_WITH_AES_256_CBC_SHA",
        [0xC023] = "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256",
        [0xC024] = "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384",
        [0xC025] = "TLS_ECDH_ECDSA_WITH_AES_128_CBC_SHA256",
        [0xC026] = "TLS_ECDH_ECDSA_WITH_AES_256_CBC_SHA384",
        [0xC027] = "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256",
        [0xC028] = "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384",
        [0xC029] = "TLS_ECDH_RSA_WITH_AES_128_CBC_SHA256",
        [0xC02A] = "TLS_ECDH_RSA_WITH_AES_256_CBC_SHA384",
        [0xC02B] = "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
        [0xC02C] = "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
        [0xC02D] = "TLS_ECDH_ECDSA_WITH_AES_128_GCM_SHA256",
        [0xC02E] = "TLS_ECDH_ECDSA_WITH_AES_256_GCM_SHA384",
        [0xC02F] = "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
        [0xC030] = "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
        [0xC031] = "TLS_ECDH_RSA_WITH_AES_128_GCM_SHA256",
        [0xC032] = "TLS_ECDH_RSA_WITH_AES_256_GCM_SHA384",
        [0xC03C] = "TLS_RSA_WITH_ARIA_128_CBC_SHA256",
        [0xC03D] = "TLS_RSA_WITH_ARIA_256_CBC_SHA384",
        [0xC044] = "TLS_DHE_RSA_WITH_ARIA_128_CBC_SHA256",
        [0xC045] = "TLS_DHE_RSA_WITH_ARIA_256_CBC_SHA384",
        [0xC046] = "TLS_DH_anon_WITH_ARIA_128_CBC_SHA256",
        [0xC047] = "TLS_DH_anon_WITH_ARIA_256_CBC_SHA384",
        [0xC048] = "TLS_ECDHE_ECDSA_WITH_ARIA_128_CBC_SHA256",
        [0xC049] = "TLS_ECDHE_ECDSA_WITH_ARIA_256_CBC_SHA384",
        [0xC04A] = "TLS_ECDH_ECDSA_WITH_ARIA_128_CBC_SHA256",
        [0xC04B] = "TLS_ECDH_ECDSA_WITH_ARIA_256_CBC_SHA384",
        [0xC04C] = "TLS_ECDHE_RSA_WITH_ARIA_128_CBC_SHA256",
        [0xC04D] = "TLS_ECDHE_RSA_WITH_ARIA_256_CBC_SHA384",
        [0xC04E] = "TLS_ECDH_RSA_WITH_ARIA_128_CBC_SHA256",
        [0xC04F] = "TLS_ECDH_RSA_WITH_ARIA_256_CBC_SHA384",
        [0xC050] = "TLS_RSA_WITH_ARIA_128_GCM_SHA256",
        [0xC051] = "TLS_RSA_WITH_ARIA_256_GCM_SHA384",
        [0xC052] = "TLS_DHE_RSA_WITH_ARIA_128_GCM_SHA256",
        [0xC053] = "TLS_DHE_RSA_WITH_ARIA_256_GCM_SHA384",
        [0xC05A] = "TLS_DH_anon_WITH_ARIA_128_GCM_SHA256",
        [0xC05B] = "TLS_DH_anon_WITH_ARIA_256_GCM_SHA384",
        [0xC05C] = "TLS_ECDHE_ECDSA_WITH_ARIA_128_GCM_SHA256",
        [0xC05D] = "TLS_ECDHE_ECDSA_WITH_ARIA_256_GCM_SHA384",
        [0xC05E] = "TLS_ECDH_ECDSA_WITH_ARIA_128_GCM_SHA256",
        [0xC05F] = "TLS_ECDH_ECDSA_WITH_ARIA_256_GCM_SHA384",
        [0xC060] = "TLS_ECDHE_RSA_WITH_ARIA_128_GCM_SHA256",
        [0xC061] = "TLS_ECDHE_RSA_WITH_ARIA_256_GCM_SHA384",
        [0xC062] = "TLS_ECDH_RSA_WITH_ARIA_128_GCM_SHA256",
        [0xC063] = "TLS_ECDH_RSA_WITH_ARIA_256_GCM_SHA384",
        [0xC072] = "TLS_ECDHE_ECDSA_WITH_CAMELLIA_128_CBC_SHA256",
        [0xC073] = "TLS_ECDHE_ECDSA_WITH_CAMELLIA_256_CBC_SHA384",
        [0xC074] = "TLS_ECDH_ECDSA_WITH_CAMELLIA_128_CBC_SHA256",
        [0xC075] = "TLS_ECDH_ECDSA_WITH_CAMELLIA_256_CBC_SHA384",
        [0xC076] = "TLS_ECDHE_RSA_WITH_CAMELLIA_128_CBC_SHA256",
        [0xC077] = "TLS_ECDHE_RSA_WITH_CAMELLIA_256_CBC_SHA384",
        [0xC078] = "TLS_ECDH_RSA_WITH_CAMELLIA_128_CBC_SHA256",
        [0xC079] = "TLS_ECDH_RSA_WITH_CAMELLIA_256_CBC_SHA384",
        [0xC07A] = "TLS_RSA_WITH_CAMELLIA_128_GCM_SHA256",
        [0xC07B] = "TLS_RSA_WITH_CAMELLIA_256_GCM_SHA384",
        [0xC07C] = "TLS_DHE_RSA_WITH_CAMELLIA_128_GCM_SHA256",
        [0xC07D] = "TLS_DHE_RSA_WITH_CAMELLIA_256_GCM_SHA384",
        [0xC084] = "TLS_DH_anon_WITH_CAMELLIA_128_GCM_SHA256",
        [0xC085] = "TLS_DH_anon_WITH_CAMELLIA_256_GCM_SHA384",
        [0xC086] = "TLS_ECDHE_ECDSA_WITH_CAMELLIA_128_GCM_SHA256",
        [0xC087] = "TLS_ECDHE_ECDSA_WITH_CAMELLIA_256_GCM_SHA384",
        [0xC088] = "TLS_ECDH_ECDSA_WITH_CAMELLIA_128_GCM_SHA256",
        [0xC089] = "TLS_ECDH_ECDSA_WITH_CAMELLIA_256_GCM_SHA384",
        [0xC08A] = "TLS_ECDHE_RSA_WITH_CAMELLIA_128_GCM_SHA256",
        [0xC08B] = "TLS_ECDHE_RSA_WITH_CAMELLIA_256_GCM_SHA384",
        [0xC08C] = "TLS_ECDH_RSA_WITH_CAMELLIA_128_GCM_SHA256",
        [0xC08D] = "TLS_ECDH_RSA_WITH_CAMELLIA_256_GCM_SHA384",
        [0xC09C] = "TLS_RSA_WITH_AES_128_CCM",
        [0xC09D] = "TLS_RSA_WITH_AES_256_CCM",
        [0xC09E] = "TLS_DHE_RSA_WITH_AES_128_CCM",
        [0xC09F] = "TLS_DHE_RSA_WITH_AES_256_CCM",
        [0xC0A0] = "TLS_RSA_WITH_AES_128_CCM_8",
        [0xC0A1] = "TLS_RSA_WITH_AES_256_CCM_8",
        [0xC0A2] = "TLS_DHE_RSA_WITH_AES_128_CCM_8",
        [0xC0A3] = "TLS_DHE_RSA_WITH_AES_256_CCM_8",
        [0xC0AC] = "TLS_ECDHE_ECDSA_WITH_AES_128_CCM",
        [0xC0AD] = "TLS_ECDHE_ECDSA_WITH_AES_256_CCM",
        [0xC0AE] = "TLS_ECDHE_ECDSA_WITH_AES_128_CCM_8",
        [0xC0AF] = "TLS_ECDHE_ECDSA_WITH_AES_256_CCM_8",
        [0xCCA8] = "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
        [0xCCA9] = "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256",
        [0xCCAA] = "TLS_DHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
    };

    internal static string Name(ushort suite) => Names.TryGetValue(suite, out string? name) ? name : "0x" + suite.ToString("X4", System.Globalization.CultureInfo.InvariantCulture);

    internal static bool UsesEcdhe(ushort suite) => Name(suite) is var name && (Starts(name, "TLS_ECDHE_") || Starts(name, "TLS_ECDH_anon_"));

    internal static bool UsesDhe(ushort suite) => Name(suite) is var name && (Starts(name, "TLS_DHE_") || Starts(name, "TLS_DH_anon_"));

    /// <summary>The suites that exist in <paramref name="version"/>.</summary>
    internal static IEnumerable<ushort> For(ushort version) => Names.Keys.Where(suite => version switch {
        TlsClientHello.Tls13 => suite >> 8 == 0x13,
        TlsClientHello.Tls12 => suite >> 8 != 0x13,
        // Suites with an authenticated cipher or a SHA-2 hash need TLS 1.2.
        _ => suite >> 8 != 0x13 && (Ends(Names[suite], "_SHA") || Ends(Names[suite], "_MD5"))
    });

    /// <summary>Rates a suite and says why it is not recommended.</summary>
    internal static (TlsCipherStrength Strength, string? Reason) Rate(ushort suite, int? dhPrimeBits) {
        string name = Name(suite);
        bool Has(string part) => name.IndexOf(part, StringComparison.Ordinal) >= 0;
        if (Has("_NULL_")) { return (TlsCipherStrength.Insecure, "no encryption"); }
        if (Has("_anon_")) { return (TlsCipherStrength.Insecure, "the server is not authenticated"); }
        if (Has("_EXPORT_")) { return (TlsCipherStrength.Insecure, "export-grade encryption"); }
        if (Has("_RC4_")) { return (TlsCipherStrength.Insecure, "RC4"); }
        if (Has("_RC2_") || Has("_DES_CBC_")) { return (TlsCipherStrength.Insecure, "56-bit encryption or less"); }
        if (Has("_3DES_") || Has("_IDEA_")) { return (TlsCipherStrength.Insecure, "64-bit blocks (Sweet32)"); }
        if (dhPrimeBits < 2048) { return (TlsCipherStrength.Insecure, $"{dhPrimeBits}-bit Diffie-Hellman"); }
        if (suite >> 8 == 0x13) { return (TlsCipherStrength.Recommended, null); }
        if (Starts(name, "TLS_RSA_") || Starts(name, "TLS_ECDH_")) { return (TlsCipherStrength.Weak, "no forward secrecy"); }
        if (Has("_CBC_")) { return (TlsCipherStrength.Acceptable, "CBC mode"); }
        return Starts(name, "TLS_DHE_") ? (TlsCipherStrength.Acceptable, "finite-field Diffie-Hellman") : (TlsCipherStrength.Recommended, null);
    }

    private static bool Starts(string name, string start) => name.StartsWith(start, StringComparison.Ordinal);
    private static bool Ends(string name, string end) => name.EndsWith(end, StringComparison.Ordinal);
}
