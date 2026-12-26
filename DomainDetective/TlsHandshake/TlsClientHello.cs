using System;
using System.Collections.Generic;
using System.Globalization;
using System.Net;
using System.Text;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Math.EC.Rfc7748;
using Org.BouncyCastle.Security;

namespace DomainDetective;

/// <summary>Builds ClientHello records for probes that only need the server's first flight (RFC 8446 section 4.1.2, RFC 5246 section 7.4.1.2).</summary>
internal static class TlsClientHello {
    internal const ushort Ssl3 = 0x0300;
    internal const ushort Tls10 = 0x0301;
    internal const ushort Tls11 = 0x0302;
    internal const ushort Tls12 = 0x0303;
    internal const ushort Tls13 = 0x0304;

    private static readonly ushort[] Tls13CipherSuites = { 0x1301, 0x1302, 0x1303 };

    // ECDHE AEAD and CBC suites, then plain RSA and 3DES, so a server that offers an old version can still pick one.
    private static readonly ushort[] ClassicCipherSuites = {
        0xC02B, 0xC02F, 0xC02C, 0xC030, 0xCCA9, 0xCCA8, 0xC009, 0xC013, 0xC00A, 0xC014,
        0x009E, 0x009F, 0x0033, 0x0039, 0x009C, 0x009D, 0x002F, 0x0035, 0xC012, 0x000A
    };

    private static readonly ushort[] SignatureAlgorithms = {
        0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601, 0x0807, 0x0808, 0x0203, 0x0201
    };

    private static readonly int[] ClassicGroups = {
        TlsNamedGroups.X25519, TlsNamedGroups.Secp256r1, TlsNamedGroups.Secp384r1, TlsNamedGroups.Secp521r1,
        TlsNamedGroups.Ffdhe2048, TlsNamedGroups.Ffdhe3072
    };

    private static readonly SecureRandom Random = new();

    /// <summary>
    /// Builds a TLS 1.3/1.2 ClientHello. With <paramref name="offerHybrid"/> it lists X25519MLKEM768 first and sends
    /// key shares for it and X25519, as current browsers do; otherwise it offers classical groups only.
    /// </summary>
    internal static byte[] KeyExchange(string serverName, bool offerHybrid) {
        var groups = new List<int>();
        var shares = new List<(int Group, byte[] Key)>();
        byte[] x25519 = X25519PublicKey();
        if (offerHybrid) {
            groups.Add(TlsNamedGroups.X25519MlKem768);
            byte[] mlKem = MlKem768EncapsulationKey();
            // draft-ietf-tls-ecdhe-mlkem: the X25519MLKEM768 share is the ML-KEM-768 encapsulation key, then the X25519 share.
            var hybrid = new byte[mlKem.Length + x25519.Length];
            Buffer.BlockCopy(mlKem, 0, hybrid, 0, mlKem.Length);
            Buffer.BlockCopy(x25519, 0, hybrid, mlKem.Length, x25519.Length);
            shares.Add((TlsNamedGroups.X25519MlKem768, hybrid));
        }
        groups.AddRange(ClassicGroups);
        shares.Add((TlsNamedGroups.X25519, x25519));
        return Build(serverName, Tls12, offerTls13: true, groups, shares);
    }

    /// <summary>
    /// Builds a ClientHello that offers exactly one protocol version: TLS 1.3 through supported_versions, or an older
    /// version through the legacy version field alone.
    /// </summary>
    internal static byte[] SingleVersion(string serverName, ushort version) {
        if (version == Tls13) {
            byte[] x25519 = X25519PublicKey();
            return Build(serverName, Tls12, offerTls13: true, ClassicGroups, new[] { (TlsNamedGroups.X25519, x25519) }, tls13Only: true);
        }
        return Build(serverName, version, offerTls13: false, ClassicGroups, Array.Empty<(int, byte[])>());
    }

    /// <summary>Builds a ClientHello that offers one protocol version and only <paramref name="cipherSuites"/>.</summary>
    internal static byte[] CipherSuites(string serverName, ushort version, IReadOnlyList<ushort> cipherSuites) {
        if (version == Tls13) {
            return Build(serverName, Tls12, offerTls13: true, ClassicGroups, new[] { (TlsNamedGroups.X25519, X25519PublicKey()) }, tls13Only: true, cipherSuites);
        }
        return Build(serverName, version, offerTls13: false, ClassicGroups, Array.Empty<(int, byte[])>(), cipherSuites: cipherSuites);
    }

    private static byte[] Build(string serverName, ushort legacyVersion, bool offerTls13, IReadOnlyList<int> groups,
        IReadOnlyList<(int Group, byte[] Key)> shares, bool tls13Only = false, IReadOnlyList<ushort>? cipherSuites = null) {
        var body = new TlsWriter();
        body.U16(legacyVersion);
        body.Bytes(RandomBytes(32));
        body.U8(32);
        body.Bytes(RandomBytes(32));
        var suites = new List<ushort>();
        if (cipherSuites != null) {
            suites.AddRange(cipherSuites);
        } else {
            if (offerTls13) { suites.AddRange(Tls13CipherSuites); }
            if (!tls13Only) { suites.AddRange(ClassicCipherSuites); }
        }
        suites.Add(0x00FF); // TLS_EMPTY_RENEGOTIATION_INFO_SCSV
        body.U16(suites.Count * 2);
        foreach (ushort suite in suites) { body.U16(suite); }
        body.U8(1);
        body.U8(0);

        var extensions = new TlsWriter();
        string? sni = SniName(serverName);
        if (sni != null) {
            byte[] name = Encoding.ASCII.GetBytes(sni);
            extensions.Extension(0x0000, e => { e.U16(name.Length + 3); e.U8(0); e.U16(name.Length); e.Bytes(name); });
        }
        extensions.Extension(0x000A, e => { e.U16(groups.Count * 2); foreach (int g in groups) { e.U16(g); } });
        extensions.Extension(0x000B, e => { e.U8(1); e.U8(0); });
        extensions.Extension(0x000D, e => { e.U16(SignatureAlgorithms.Length * 2); foreach (ushort s in SignatureAlgorithms) { e.U16(s); } });
        extensions.Extension(0x0017, _ => { });
        if (offerTls13) {
            extensions.Extension(0x002B, e => {
                if (tls13Only) { e.U8(2); e.U16(Tls13); } else { e.U8(4); e.U16(Tls13); e.U16(Tls12); }
            });
            extensions.Extension(0x002D, e => { e.U8(1); e.U8(1); });
            extensions.Extension(0x0033, e => {
                int length = 0;
                foreach (var share in shares) { length += 4 + share.Key.Length; }
                e.U16(length);
                foreach (var share in shares) { e.U16(share.Group); e.U16(share.Key.Length); e.Bytes(share.Key); }
            });
        }
        extensions.Extension(0xFF01, e => e.U8(0));
        byte[] extensionBytes = extensions.ToArray();
        body.U16(extensionBytes.Length);
        body.Bytes(extensionBytes);

        byte[] bodyBytes = body.ToArray();
        var record = new TlsWriter();
        record.U8(22);
        record.U16(Tls10);
        record.U16(bodyBytes.Length + 4);
        record.U8(1);
        record.U24(bodyBytes.Length);
        record.Bytes(bodyBytes);
        return record.ToArray();
    }

    // RFC 6066: server_name carries an ASCII DNS host name (A-labels for internationalized names), never an IP literal.
    internal static string? SniName(string serverName) {
        if (string.IsNullOrWhiteSpace(serverName)) { return null; }
        string trimmed = serverName.Trim().TrimEnd('.');
        if (IPAddress.TryParse(trimmed.Trim('[', ']'), out _)) { return null; }
        try {
            return Idn.GetAscii(trimmed);
        } catch (ArgumentException) {
            return trimmed;
        }
    }

    private static readonly IdnMapping Idn = new();

    private static byte[] X25519PublicKey() {
        var privateKey = new byte[X25519.ScalarSize];
        X25519.GeneratePrivateKey(Random, privateKey);
        var publicKey = new byte[X25519.PointSize];
        X25519.GeneratePublicKey(privateKey, 0, publicKey, 0);
        return publicKey;
    }

    private static byte[] MlKem768EncapsulationKey() {
        var generator = new MLKemKeyPairGenerator();
        generator.Init(new MLKemKeyGenerationParameters(Random, MLKemParameters.ml_kem_768));
        return ((MLKemPublicKeyParameters)generator.GenerateKeyPair().Public).GetEncoded();
    }

    private static byte[] RandomBytes(int count) {
        var bytes = new byte[count];
        Random.NextBytes(bytes);
        return bytes;
    }

    private sealed class TlsWriter {
        private readonly List<byte> _bytes = new();
        internal void U8(int value) => _bytes.Add((byte)value);
        internal void U16(int value) { _bytes.Add((byte)(value >> 8)); _bytes.Add((byte)value); }
        internal void U24(int value) { _bytes.Add((byte)(value >> 16)); U16(value & 0xFFFF); }
        internal void Bytes(byte[] value) => _bytes.AddRange(value);
        internal void Extension(int type, Action<TlsWriter> write) {
            var content = new TlsWriter();
            write(content);
            byte[] data = content.ToArray();
            U16(type);
            U16(data.Length);
            Bytes(data);
        }
        internal byte[] ToArray() => _bytes.ToArray();
    }
}
