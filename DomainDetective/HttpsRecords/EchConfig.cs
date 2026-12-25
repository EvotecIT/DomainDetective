using System;
using System.Collections.Generic;
using System.Globalization;
using System.Text;

namespace DomainDetective;

/// <summary>One Encrypted Client Hello configuration from an HTTPS record (RFC 9849).</summary>
public sealed class EchConfig {
    private const ushort CurrentVersion = 0xfe0d;

    /// <summary>Version of the configuration; 0xfe0d is the only one in use.</summary>
    public int Version { get; private set; }

    /// <summary>Identifier the server uses to find the key.</summary>
    public int? ConfigId { get; private set; }

    /// <summary>Key encapsulation mechanism, for example "X25519".</summary>
    public string? KeyMechanism { get; private set; }

    /// <summary>Name that clients send in clear text instead of the real host name.</summary>
    public string? PublicName { get; private set; }

    /// <summary>Whether clients can use this configuration: a current version, a known key mechanism and cipher suite, a host name as public name, and no unknown mandatory or repeated extension.</summary>
    public bool Usable { get; private set; }

    /// <summary>Reads the value of an <c>ech</c> parameter.</summary>
    /// <param name="data">The ECHConfigList.</param>
    /// <param name="configs">The configurations, in order of preference; empty when the list could not be read.</param>
    /// <param name="error">Why the list could not be read; null on success.</param>
    /// <returns>True when the whole list was read.</returns>
    public static bool TryParseList(byte[]? data, out IReadOnlyList<EchConfig> configs, out string? error) {
        var result = new List<EchConfig>();
        configs = result;
        error = null;
        try {
            var list = new Reader(data ?? Array.Empty<byte>());
            Reader items = list.Block(2);
            if (!list.AtEnd || items.AtEnd) {
                error = items.AtEnd ? "the list is empty" : "there is data after the list";
                return false;
            }
            while (!items.AtEnd) {
                var config = new EchConfig { Version = items.Number(2) };
                Reader contents = items.Block(2);
                // Clients skip versions they do not know, so their contents are not checked.
                if (config.Version == CurrentVersion) {
                    config.Read(contents);
                }
                result.Add(config);
            }
            return true;
        } catch (FormatException ex) {
            // Clients reject the whole value, also when it starts with a good configuration.
            result.Clear();
            error = ex.Message;
            return false;
        }
    }

    private void Read(Reader contents) {
        ConfigId = contents.Number(1);
        int mechanism = contents.Number(2);
        KeyMechanism = mechanism switch {
            0x0010 => "P-256",
            0x0011 => "P-384",
            0x0012 => "P-521",
            0x0020 => "X25519",
            0x0021 => "X448",
            0x647a => "X25519MLKEM768",
            _ => "0x" + mechanism.ToString("x4", CultureInfo.InvariantCulture)
        };
        bool known = !KeyMechanism.StartsWith("0x", StringComparison.Ordinal);
        int keyLength = contents.Block(2).Remaining;
        int expected = mechanism switch { 0x0010 => 65, 0x0011 => 97, 0x0012 => 133, 0x0020 => 32, 0x0021 => 56, 0x647a => 1216, _ => keyLength };
        if (keyLength == 0 || keyLength != expected) {
            throw new FormatException("the public key does not have the right length");
        }
        bool knownSuite = false;
        Reader suites = contents.Block(2);
        if (suites.AtEnd || suites.Remaining % 4 != 0) {
            throw new FormatException("the cipher suites are not valid");
        }
        while (!suites.AtEnd) {
            // HKDF with SHA-256, 384 or 512, and AES-128-GCM, AES-256-GCM or ChaCha20-Poly1305 (RFC 9180).
            bool hash = suites.Number(2) is >= 1 and <= 3;
            bool cipher = suites.Number(2) is >= 1 and <= 3;
            knownSuite |= hash && cipher;
        }
        contents.Number(1);
        PublicName = contents.Block(1).Text();
        // Clients skip a configuration with another kind of name and use the next one.
        bool hostName = PublicName.Length > 0 && Uri.CheckHostName(PublicName) == UriHostNameType.Dns;
        bool mandatoryExtension = false;
        bool repeatedExtension = false;
        var types = new HashSet<int>();
        Reader extensions = contents.Block(2);
        while (!extensions.AtEnd) {
            // The high bit marks an extension that clients must understand. None is defined yet.
            int type = extensions.Number(2);
            mandatoryExtension |= (type & 0x8000) != 0;
            repeatedExtension |= !types.Add(type);
            extensions.Block(2);
        }
        if (!contents.AtEnd) {
            throw new FormatException("there is data after a configuration");
        }
        Usable = known && knownSuite && hostName && !mandatoryExtension && !repeatedExtension;
    }

    private sealed class Reader {
        private readonly byte[] _data;
        private readonly int _end;
        private int _position;

        internal Reader(byte[] data) : this(data, 0, data.Length) { }

        private Reader(byte[] data, int start, int end) {
            _data = data;
            _position = start;
            _end = end;
        }

        internal bool AtEnd => _position == _end;

        internal int Remaining => _end - _position;

        internal int Number(int bytes) {
            if (Remaining < bytes) {
                throw new FormatException("the data ends too early");
            }
            int value = 0;
            for (int i = 0; i < bytes; i++) {
                value = value << 8 | _data[_position++];
            }
            return value;
        }

        internal Reader Block(int lengthBytes) {
            int length = Number(lengthBytes);
            if (Remaining < length) {
                throw new FormatException("the data ends too early");
            }
            var block = new Reader(_data, _position, _position + length);
            _position += length;
            return block;
        }

        internal string Text() => Encoding.ASCII.GetString(_data, _position, Remaining);
    }
}
