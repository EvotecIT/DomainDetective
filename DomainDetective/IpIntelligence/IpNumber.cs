using System;
using System.Globalization;
using System.Net;
using System.Net.Sockets;

namespace DomainDetective.IpIntelligence;

/// <summary>
/// An IPv4 or IPv6 address as a 128-bit unsigned number, for range comparisons without allocating. IPv4 addresses
/// (and IPv4-mapped IPv6 addresses) use the low 32 bits with <see cref="IsIPv6"/> false.
/// </summary>
internal readonly struct IpNumber : IComparable<IpNumber>, IEquatable<IpNumber> {
    internal readonly ulong High;
    internal readonly ulong Low;
    internal readonly bool IsIPv6;

    internal IpNumber(ulong high, ulong low, bool isIPv6) {
        High = high;
        Low = low;
        IsIPv6 = isIPv6;
    }

    internal static bool TryParse(string? text, out IpNumber value) {
        value = default;
        if (string.IsNullOrWhiteSpace(text) || !IPAddress.TryParse(text!.Trim(), out IPAddress? address)) {
            return false;
        }
        value = From(address);
        return true;
    }

    internal static IpNumber From(IPAddress address) {
        if (address.IsIPv4MappedToIPv6) {
            address = address.MapToIPv4();
        }
        byte[] bytes = address.GetAddressBytes();
        if (address.AddressFamily == AddressFamily.InterNetwork) {
            ulong v4 = ((ulong)bytes[0] << 24) | ((ulong)bytes[1] << 16) | ((ulong)bytes[2] << 8) | bytes[3];
            return new IpNumber(0, v4, false);
        }
        ulong high = 0, low = 0;
        for (int i = 0; i < 8; i++) {
            high = (high << 8) | bytes[i];
            low = (low << 8) | bytes[i + 8];
        }
        return new IpNumber(high, low, true);
    }

    /// <summary>Parses a CIDR prefix into its first and last address.</summary>
    internal static bool TryParseCidr(string? text, out IpNumber first, out IpNumber last) {
        first = last = default;
        if (!IpCidrRange.TryParse(text, out IpCidrRange range)) {
            return false;
        }
        first = From(range.Network);
        last = first.WithHostBitsSet(range.PrefixLength);
        return true;
    }

    internal IpNumber WithHostBitsSet(int prefixLength) {
        int bits = IsIPv6 ? 128 : 32;
        int host = bits - prefixLength;
        if (host <= 0) {
            return this;
        }
        if (!IsIPv6) {
            ulong mask = host >= 32 ? 0xFFFFFFFFUL : (1UL << host) - 1;
            return new IpNumber(0, Low | mask, false);
        }
        ulong lowMask = host >= 64 ? ulong.MaxValue : (1UL << host) - 1;
        ulong highMask = host <= 64 ? 0 : host >= 128 ? ulong.MaxValue : (1UL << (host - 64)) - 1;
        return new IpNumber(High | highMask, Low | lowMask, true);
    }

    internal IPAddress ToAddress() {
        if (!IsIPv6) {
            return new IPAddress(new[] { (byte)(Low >> 24), (byte)(Low >> 16), (byte)(Low >> 8), (byte)Low });
        }
        var bytes = new byte[16];
        for (int i = 0; i < 8; i++) {
            bytes[7 - i] = (byte)(High >> (8 * i));
            bytes[15 - i] = (byte)(Low >> (8 * i));
        }
        return new IPAddress(bytes);
    }

    public int CompareTo(IpNumber other) {
        if (IsIPv6 != other.IsIPv6) {
            return IsIPv6 ? 1 : -1;
        }
        int high = High.CompareTo(other.High);
        return high != 0 ? high : Low.CompareTo(other.Low);
    }

    public bool Equals(IpNumber other) => High == other.High && Low == other.Low && IsIPv6 == other.IsIPv6;

    public override bool Equals(object? obj) => obj is IpNumber other && Equals(other);

    public override int GetHashCode() => (High.GetHashCode() * 397) ^ Low.GetHashCode() ^ (IsIPv6 ? 1 : 0);

    public override string ToString() => ToAddress().ToString();

    /// <summary>Formats a range as a CIDR when it is exactly one prefix, otherwise as "first - last".</summary>
    internal static string FormatRange(IpNumber first, IpNumber last) {
        int bits = first.IsIPv6 ? 128 : 32;
        for (int prefix = 0; prefix <= bits; prefix++) {
            if (first.WithHostBitsSet(prefix).Equals(last) && IsNetworkStart(first, prefix)) {
                return first + "/" + prefix.ToString(CultureInfo.InvariantCulture);
            }
        }
        return first + " - " + last;
    }

    private static bool IsNetworkStart(IpNumber value, int prefix) {
        IpCidrRange range = new IpCidrRange(value.ToAddress(), prefix);
        return From(range.Network).Equals(value);
    }
}
