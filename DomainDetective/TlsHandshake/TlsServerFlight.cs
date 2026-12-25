using System;
using System.Collections.Generic;

namespace DomainDetective;

/// <summary>What the server's first flight answered to a probe ClientHello.</summary>
internal enum TlsServerFlightKind {
    /// <summary>The flight was not read: the connection failed, timed out or the server sent nothing usable.</summary>
    None,
    /// <summary>A ServerHello.</summary>
    ServerHello,
    /// <summary>A HelloRetryRequest: the server wants a key share for a different group.</summary>
    HelloRetryRequest,
    /// <summary>A TLS alert before any ServerHello.</summary>
    Alert,
    /// <summary>The server closed or reset the connection before answering.</summary>
    Closed,
    /// <summary>The bytes are not a TLS handshake answer, such as a plaintext HTTP or SMTP reply.</summary>
    NotTls
}

/// <summary>The parsed first flight of a server: version, cipher suite and key exchange group, or the alert it sent instead.</summary>
internal sealed class TlsServerFlight {
    // SHA-256("HelloRetryRequest"), the fixed ServerHello.random of a HelloRetryRequest (RFC 8446 section 4.1.3).
    private static readonly byte[] HelloRetryRequestRandom = {
        0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11, 0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, 0x91,
        0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E, 0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C
    };

    internal TlsServerFlightKind Kind { get; private set; }
    /// <summary>Negotiated version: supported_versions when present, otherwise ServerHello.legacy_version.</summary>
    internal ushort Version { get; private set; }
    internal ushort CipherSuite { get; private set; }
    /// <summary>Key exchange group: the TLS 1.3 key_share (or HelloRetryRequest selection), or the TLS 1.2 ECDHE named curve.</summary>
    internal int? Group { get; private set; }
    /// <summary>Prime size of a TLS 1.2 finite-field DHE exchange with explicit parameters.</summary>
    internal int? DhPrimeBits { get; private set; }
    /// <summary>TLS 1.2 or older handshake without a ServerKeyExchange: RSA key transport.</summary>
    internal bool RsaKeyTransport { get; private set; }
    internal byte? AlertDescription { get; private set; }
    /// <summary>Certificates of a TLS 1.2 or older handshake, server certificate first. TLS 1.3 encrypts them, so they are missing there.</summary>
    internal IReadOnlyList<byte[]>? Certificates { get; private set; }
    internal string? Failure { get; init; }

    internal static TlsServerFlight Unanswered(TlsServerFlightKind kind, string? failure, bool helloSent = true) =>
        new() { Kind = kind, Failure = failure, HelloSent = helloSent };

    /// <summary>False when the connection failed before the ClientHello was written, so the server never saw it.</summary>
    internal bool HelloSent { get; private set; } = true;

    /// <summary>
    /// Parses the bytes received so far. Returns null while more bytes are needed, so a caller can read until the
    /// ServerHello (and for TLS 1.2 or older, the key exchange message that follows it) is complete. With
    /// <paramref name="final"/> the stream has ended, so a ServerHello without its key exchange message is returned as is.
    /// </summary>
    internal static TlsServerFlight? TryParse(byte[] data, int length, bool final = false) {
        var handshake = new List<byte>();
        int offset = 0;
        while (offset < length) {
            byte type = data[offset];
            if (type < 20 || type > 23) {
                return new TlsServerFlight { Kind = TlsServerFlightKind.NotTls };
            }
            if (length - offset < 5) { break; }
            if (data[offset + 1] != 3) {
                return new TlsServerFlight { Kind = TlsServerFlightKind.NotTls };
            }
            int recordLength = (data[offset + 3] << 8) | data[offset + 4];
            if (length - offset - 5 < recordLength) { break; }
            int content = offset + 5;
            if (type == 21 && handshake.Count == 0) {
                return new TlsServerFlight {
                    Kind = TlsServerFlightKind.Alert,
                    AlertDescription = recordLength >= 2 ? data[content + 1] : null
                };
            }
            if (type == 22) {
                for (int i = 0; i < recordLength; i++) { handshake.Add(data[content + i]); }
            } else if (type == 23 && handshake.Count == 0) {
                return new TlsServerFlight { Kind = TlsServerFlightKind.NotTls };
            }
            offset = content + recordLength;
            var flight = ParseHandshake(handshake, final: false);
            if (flight != null) { return flight; }
        }
        return final ? ParseHandshake(handshake, final: true) : null;
    }

    private static TlsServerFlight? ParseHandshake(List<byte> messages, bool final) {
        int offset = 0;
        TlsServerFlight? flight = null;
        while (messages.Count - offset >= 4) {
            byte type = messages[offset];
            int length = (messages[offset + 1] << 16) | (messages[offset + 2] << 8) | messages[offset + 3];
            if (messages.Count - offset - 4 < length) { break; }
            int body = offset + 4;
            if (flight == null) {
                if (type != 2) { return new TlsServerFlight { Kind = TlsServerFlightKind.NotTls }; }
                flight = ParseServerHello(messages, body, length);
                if (flight.Kind != TlsServerFlightKind.ServerHello || flight.Version >= TlsClientHello.Tls13) { return flight; }
            } else if (type == 11) {
                flight.Certificates = ReadCertificates(messages, body, length);
            } else if (type == 12) {
                flight.ReadServerKeyExchange(messages, body, length);
                return flight;
            } else if (type == 14) {
                flight.RsaKeyTransport = true;
                return flight;
            }
            offset = body + length;
        }
        return final ? flight : null;
    }

    private static TlsServerFlight ParseServerHello(List<byte> m, int offset, int length) {
        int end = offset + length;
        if (length < 38) { return new TlsServerFlight { Kind = TlsServerFlightKind.NotTls }; }
        var flight = new TlsServerFlight { Kind = TlsServerFlightKind.ServerHello, Version = U16(m, offset) };
        bool retry = true;
        for (int i = 0; i < 32; i++) {
            if (m[offset + 2 + i] != HelloRetryRequestRandom[i]) { retry = false; break; }
        }
        int p = offset + 34;
        int sessionLength = m[p];
        p += 1 + sessionLength;
        if (p + 3 > end) { return new TlsServerFlight { Kind = TlsServerFlightKind.NotTls }; }
        flight.CipherSuite = U16(m, p);
        p += 3;
        if (p + 2 <= end) {
            int extensionsEnd = Math.Min(end, p + 2 + U16(m, p));
            p += 2;
            while (p + 4 <= extensionsEnd) {
                int type = U16(m, p);
                int extLength = U16(m, p + 2);
                int data = p + 4;
                if (data + extLength > extensionsEnd) { break; }
                if (type == 0x002B && extLength == 2) {
                    flight.Version = U16(m, data);
                } else if (type == 0x0033 && extLength >= 2) {
                    flight.Group = U16(m, data);
                }
                p = data + extLength;
            }
        }
        if (retry) { flight.Kind = TlsServerFlightKind.HelloRetryRequest; }
        return flight;
    }

    // RFC 5246 section 7.4.2: a length-prefixed list of length-prefixed certificates. Null when the lengths do not add up.
    private static List<byte[]>? ReadCertificates(List<byte> m, int offset, int length) {
        int end = offset + length;
        int position = offset + 3;
        if (length < 3 || position + U24(m, offset) != end) { return null; }
        var certificates = new List<byte[]>();
        while (position < end) {
            if (end - position < 3) { return null; }
            int size = U24(m, position);
            position += 3;
            if (size == 0 || size > end - position) { return null; }
            certificates.Add(m.GetRange(position, size).ToArray());
            position += size;
        }
        return certificates;
    }

    private static int U24(List<byte> m, int offset) => (m[offset] << 16) | (m[offset + 1] << 8) | m[offset + 2];

    // RFC 8422 section 5.4: ECParameters start with curve_type; named_curve (3) is followed by the group code point.
    // RFC 5246 section 7.4.3: DHE parameters start with the length-prefixed prime.
    private void ReadServerKeyExchange(List<byte> m, int offset, int length) {
        if (length >= 3 && m[offset] == 3 && IsEcdhe(CipherSuite)) {
            Group = U16(m, offset + 1);
        } else if (length >= 2 && IsFiniteFieldDhe(CipherSuite)) {
            int primeBytes = U16(m, offset);
            int leading = primeBytes > 0 && offset + 2 < m.Count ? m[offset + 2] : 0;
            DhPrimeBits = primeBytes * 8 - (leading == 0 ? 8 : LeadingZeroBits(leading));
        }
    }

    private static bool IsEcdhe(ushort suite) => suite >= 0xC000 && suite <= 0xC0FF || suite >= 0xCCA8 && suite <= 0xCCAE && suite != 0xCCAA;

    private static bool IsFiniteFieldDhe(ushort suite) => suite is 0x0033 or 0x0039 or 0x0067 or 0x006B or 0x009E or 0x009F or 0xCCAA or 0x0016;

    private static int LeadingZeroBits(int value) {
        int bits = 0;
        for (int mask = 0x80; mask > 0 && (value & mask) == 0; mask >>= 1) { bits++; }
        return bits;
    }

    private static ushort U16(List<byte> m, int offset) => (ushort)((m[offset] << 8) | m[offset + 1]);

    /// <summary>Version name such as <c>TLS 1.3</c>.</summary>
    internal static string VersionName(ushort version) => version switch {
        0x0304 => "TLS 1.3",
        0x0303 => "TLS 1.2",
        0x0302 => "TLS 1.1",
        0x0301 => "TLS 1.0",
        0x0300 => "SSL 3.0",
        _ => "0x" + version.ToString("X4", System.Globalization.CultureInfo.InvariantCulture)
    };

    /// <summary>Alert name for the common handshake alerts (RFC 8446 section 6).</summary>
    internal static string AlertName(byte? description) => description switch {
        null => "an alert",
        40 => "handshake_failure",
        47 => "illegal_parameter",
        50 => "decode_error",
        70 => "protocol_version",
        71 => "insufficient_security",
        80 => "internal_error",
        112 => "unrecognized_name",
        _ => "alert " + description.Value.ToString(System.Globalization.CultureInfo.InvariantCulture)
    };
}
