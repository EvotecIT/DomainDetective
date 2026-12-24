using System;
using System.Net;

namespace DomainDetective;

/// <summary>
/// Represents an IP network in CIDR notation.
/// </summary>
public readonly struct IpCidrRange {
    /// <summary>Base network address.</summary>
    public IPAddress Network { get; }
    /// <summary>Prefix length.</summary>
    public int PrefixLength { get; }

    // Set when an IPv4-mapped IPv6 range was turned into IPv4, so that IPv6 ranges can still recognize it.
    private readonly bool _wasMapped;

    /// <summary>Initializes a new instance of the IpCidrRange class.</summary>
    public IpCidrRange(IPAddress network, int prefixLength) {
        if (network == null) {
            throw new ArgumentNullException(nameof(network));
        }
        _wasMapped = network.IsIPv4MappedToIPv6 && prefixLength >= 96;
        if (_wasMapped) {
            network = network.MapToIPv4();
            prefixLength -= 96;
        }
        int bitCount = network.GetAddressBytes().Length * 8;
        if (prefixLength < 0 || prefixLength > bitCount) {
            throw new ArgumentOutOfRangeException(nameof(prefixLength));
        }
        Network = new IPAddress(ApplyMask(network.GetAddressBytes(), prefixLength));
        PrefixLength = prefixLength;
    }

    private IpCidrRange(int prefixLength, IPAddress network, bool wasMapped) {
        _wasMapped = wasMapped;
        Network = network;
        PrefixLength = prefixLength;
    }

    /// <summary>Creates a range from its exact first address. Unlike the constructor, IPv4-mapped blocks stay IPv6.</summary>
    internal static IpCidrRange FromFirstAddress(IPAddress network, int prefixLength) => new(prefixLength, network, false);

    /// <summary>Creates a part of this range from its exact first address.</summary>
    internal IpCidrRange Part(IPAddress network, int prefixLength) => new(prefixLength, network, _wasMapped);

    /// <summary>Checks if the range contains the specified address.</summary>
    public bool Contains(IPAddress address) {
        if (address == null) {
            throw new ArgumentNullException(nameof(address));
        }
        if (Network.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork &&
            address.IsIPv4MappedToIPv6) {
            address = address.MapToIPv4();
        }
        if (address.AddressFamily != Network.AddressFamily)
            return false;
        var addressBytes = address.GetAddressBytes();
        var networkBytes = Network.GetAddressBytes();
        var fullBytes = PrefixLength / 8;
        var remainingBits = PrefixLength % 8;
        for (int i = 0; i < fullBytes; i++) {
            if (addressBytes[i] != networkBytes[i])
                return false;
        }
        if (remainingBits == 0)
            return true;
        int mask = 0xFF << (8 - remainingBits);
        return (addressBytes[fullBytes] & mask) == (networkBytes[fullBytes] & mask);
    }

    /// <summary>Checks if the range contains the whole of another range.</summary>
    public bool Contains(IpCidrRange other) {
        if (Network.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork) {
            if (other.Network.IsIPv4MappedToIPv6) {
                other = new IpCidrRange(other.Network, other.PrefixLength);
            }
        } else if (other._wasMapped) {
            other = FromFirstAddress(other.Network.MapToIPv6(), other.PrefixLength + 96);
        }
        return other.PrefixLength >= PrefixLength && other.Network.AddressFamily == Network.AddressFamily &&
            Contains(other.Network);
    }

    /// <summary>Two ranges are equal when their network and prefix length are.</summary>
    public override bool Equals(object? obj) => obj is IpCidrRange other && PrefixLength == other.PrefixLength &&
        Equals(Network, other.Network);

    /// <inheritdoc />
    public override int GetHashCode() => ((Network?.GetHashCode() ?? 0) * 397) ^ PrefixLength;

    /// <summary>Parses a CIDR string.</summary>
    public static bool TryParse(string? text, out IpCidrRange range) {
        range = default;
        if (string.IsNullOrWhiteSpace(text))
            return false;
        var parts = text!.Trim().Split('/');
        if (parts.Length < 1 || parts.Length > 2)
            return false;
        if (!IPAddress.TryParse(parts[0].Trim(), out var addr) || addr == null)
            return false;
        int bitCount = addr.GetAddressBytes().Length * 8;
        int prefix = bitCount;
        if (parts.Length == 2 && !int.TryParse(parts[1].Trim(), out prefix))
            return false;
        if (prefix < 0 || prefix > bitCount)
            return false;
        try {
            range = new IpCidrRange(addr, prefix);
        } catch (ArgumentOutOfRangeException) {
            return false;
        }
        return true;
    }

    /// <summary>Parses a CIDR string or a single address.</summary>
    public static IpCidrRange Parse(string text) {
        if (!TryParse(text, out IpCidrRange range)) {
            throw new FormatException($"'{text}' is not a valid IPv4 or IPv6 CIDR prefix.");
        }
        return range;
    }

    /// <inheritdoc />
    public override string ToString() => Network + "/" + PrefixLength;

    private static byte[] ApplyMask(byte[] bytes, int prefixLength) {
        byte[] result = (byte[])bytes.Clone();
        int wholeBytes = prefixLength / 8;
        int remainingBits = prefixLength % 8;
        if (wholeBytes < result.Length && remainingBits > 0) {
            int mask = 0xFF << (8 - remainingBits);
            result[wholeBytes] = (byte)(result[wholeBytes] & mask);
            wholeBytes++;
        }
        for (int index = wholeBytes; index < result.Length; index++) {
            result[index] = 0;
        }
        return result;
    }
}
