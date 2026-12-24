using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Net;
using System.Numerics;
using DomainDetective.IpIntelligence;

namespace DomainDetective.Network;

/// <summary>Calculates, splits, compares and merges IPv4 and IPv6 subnets without network lookups.</summary>
public static class IpSubnetCalculator {
    // Edges of the scopes known to IpAddressClassifier. A subnet that holds one of these blocks and more spans several scopes.
    private static readonly IpCidrRange[] ScopeBlocks = new[] {
        "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12", "192.0.2.0/24",
        "192.168.0.0/16", "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "224.0.0.0/4", "240.0.0.0/4",
        "::/128", "::1/128", "2001:db8::/32", "fc00::/7", "fe80::/10", "ff00::/8"
    }.Select(IpCidrRange.Parse).Append(IpCidrRange.FromFirstAddress(IPAddress.Parse("::ffff:0:0"), 96)).ToArray();

    /// <summary>
    /// Parses a subnet written as CIDR (192.168.1.0/24), as an address with a mask (192.168.1.0 255.255.255.0)
    /// or as a single address. Host bits are cleared. Shortened IPv4 addresses such as 10/8 are rejected.
    /// </summary>
    public static bool TryParse(string? text, out IpCidrRange subnet) {
        subnet = default;
        string value = (text ?? string.Empty).Trim();
        string[] parts = value.IndexOf('/') >= 0
            ? value.Split('/').Select(part => part.Trim()).ToArray()
            : value.Split(new[] { ' ', '\t' }, StringSplitOptions.RemoveEmptyEntries);
        if (parts.Length < 1 || parts.Length > 2 || !TryParseAddress(parts[0], out IPAddress? address)) {
            return false;
        }
        int bits = address!.GetAddressBytes().Length * 8;
        int prefix = bits;
        if (parts.Length == 2 && !TryParsePrefix(parts[1], bits, out prefix)) {
            return false;
        }
        subnet = new IpCidrRange(address, prefix);
        return true;
    }

    /// <summary>Parses a subnet as <see cref="TryParse"/> does.</summary>
    /// <exception cref="FormatException">The text is not a valid subnet.</exception>
    public static IpCidrRange Parse(string text) => TryParse(text, out IpCidrRange subnet)
        ? subnet
        : throw new FormatException($"'{text}' is not a valid IPv4 or IPv6 subnet.");

    /// <summary>Describes a subnet given as text.</summary>
    /// <exception cref="FormatException">The text is not a valid subnet.</exception>
    public static IpSubnetInfo Describe(string subnet) => Describe(Parse(subnet));

    /// <summary>Describes a subnet: masks, usable addresses, size and scope.</summary>
    public static IpSubnetInfo Describe(IpCidrRange subnet) {
        IpNumber first = IpNumber.FromExact(subnet.Network);
        IpNumber last = first.WithHostBitsSet(subnet.PrefixLength);
        int bits = first.IsIPv6 ? 128 : 32;
        BigInteger count = BigInteger.One << (bits - subnet.PrefixLength);
        var info = new IpSubnetInfo(subnet) {
            LastAddress = last.ToString(),
            FirstUsableAddress = first.ToString(),
            LastUsableAddress = last.ToString(),
            AddressCount = count,
            UsableAddressCount = count,
            Scope = GetScope(subnet)
        };
        if (!first.IsIPv6) {
            IpNumber wildcard = new IpNumber(0, 0, false).WithHostBitsSet(subnet.PrefixLength);
            info.WildcardMask = wildcard.ToString();
            info.SubnetMask = new IpNumber(0, ~wildcard.Low & uint.MaxValue, false).ToString();
            // Both addresses of a /31 are usable on point-to-point links (RFC 3021).
            if (subnet.PrefixLength < 31) {
                info.BroadcastAddress = last.ToString();
                info.FirstUsableAddress = first.Next().ToString();
                info.LastUsableAddress = new IpNumber(0, last.Low - 1, false).ToString();
                info.UsableAddressCount = count - 2;
            }
        }
        return info;
    }

    /// <summary>Splits a subnet into smaller ones. Results are produced on demand because an IPv6 subnet can have billions.</summary>
    /// <param name="subnet">Subnet to split.</param>
    /// <param name="prefixLength">Prefix length of the resulting subnets.</param>
    public static IEnumerable<IpCidrRange> Split(IpCidrRange subnet, int prefixLength) {
        CountSubnets(subnet, prefixLength);
        return Enumerate();

        IEnumerable<IpCidrRange> Enumerate() {
            IpNumber current = IpNumber.FromExact(subnet.Network);
            IpNumber last = current.WithHostBitsSet(subnet.PrefixLength);
            while (true) {
                yield return subnet.Part(current.ToAddress(), prefixLength);
                IpNumber end = current.WithHostBitsSet(prefixLength);
                if (end.CompareTo(last) >= 0) {
                    yield break;
                }
                current = end.Next();
            }
        }
    }

    /// <summary>Returns how many subnets of the given prefix length fit in a subnet.</summary>
    public static BigInteger CountSubnets(IpCidrRange subnet, int prefixLength) {
        int bits = subnet.Network.GetAddressBytes().Length * 8;
        if (prefixLength < subnet.PrefixLength || prefixLength > bits) {
            throw new ArgumentOutOfRangeException(nameof(prefixLength), prefixLength,
                $"The new prefix length for {subnet} must be between {subnet.PrefixLength} and {bits}.");
        }
        return BigInteger.One << (prefixLength - subnet.PrefixLength);
    }

    /// <summary>Returns the prefix length that splits a subnet into at least the given number of equal subnets.</summary>
    public static int GetPrefixLengthForCount(IpCidrRange subnet, int count) {
        if (count < 1) {
            throw new ArgumentOutOfRangeException(nameof(count), count, "The number of subnets must be at least 1.");
        }
        int prefixLength = subnet.PrefixLength;
        for (long total = 1; total < count; total *= 2) {
            prefixLength++;
        }
        if (prefixLength > subnet.Network.GetAddressBytes().Length * 8) {
            throw new ArgumentOutOfRangeException(nameof(count), count, $"{subnet} has fewer than {count} addresses.");
        }
        return prefixLength;
    }

    /// <summary>Finds the subnets that contain an address or a whole subnet.</summary>
    public static IpSubnetMatch Match(IpCidrRange address, IEnumerable<IpCidrRange> subnets) {
        if (subnets == null) {
            throw new ArgumentNullException(nameof(subnets));
        }
        int bits = address.Network.GetAddressBytes().Length * 8;
        return new IpSubnetMatch(
            address.PrefixLength == bits ? address.Network.ToString() : address.ToString(),
            subnets.Where(subnet => subnet.Contains(address))
                .OrderBy(subnet => subnet.Network.GetAddressBytes().Length * 8 - subnet.PrefixLength)
                .Select(subnet => subnet.ToString())
                .Distinct()
                .ToArray());
    }

    /// <summary>
    /// Merges subnets, addresses and ranges such as "192.0.2.10 - 192.0.2.20" into the fewest subnets that cover exactly
    /// the same addresses. IPv4 subnets come first, each family in address order.
    /// </summary>
    /// <exception cref="FormatException">An entry is not a valid subnet or range.</exception>
    public static IReadOnlyList<IpCidrRange> Merge(IEnumerable<string> entries) {
        if (entries == null) {
            throw new ArgumentNullException(nameof(entries));
        }
        return Merge(entries.Select(entry => TryParseRange(entry, out IpNumber first, out IpNumber last)
            ? (first, last)
            : throw new FormatException($"'{entry}' is not a valid IPv4 or IPv6 subnet or range.")));
    }

    /// <summary>Merges subnets into the fewest subnets that cover exactly the same addresses.</summary>
    public static IReadOnlyList<IpCidrRange> Merge(IEnumerable<IpCidrRange> subnets) {
        if (subnets == null) {
            throw new ArgumentNullException(nameof(subnets));
        }
        return Merge(subnets.Select(ToRange));
    }

    /// <summary>Tells whether text is a subnet, address or range that <see cref="Merge(IEnumerable{string})"/> accepts.</summary>
    public static bool IsSubnetOrRange(string? text) => TryParseRange(text, out _, out _);

    private static IReadOnlyList<IpCidrRange> Merge(IEnumerable<(IpNumber First, IpNumber Last)> ranges) {
        var result = new List<IpCidrRange>();
        (IpNumber First, IpNumber Last)? open = null;
        foreach ((IpNumber First, IpNumber Last) range in ranges.OrderBy(range => range.First).ThenBy(range => range.Last)) {
            if (open is not { } current) {
                open = range;
            } else if (Touches(current.Last, range.First)) {
                open = (current.First, current.Last.CompareTo(range.Last) >= 0 ? current.Last : range.Last);
            } else {
                AddSubnets(current.First, current.Last, result);
                open = range;
            }
        }
        if (open is { } remaining) {
            AddSubnets(remaining.First, remaining.Last, result);
        }
        return result;
    }

    private static bool Touches(IpNumber last, IpNumber next) =>
        last.IsIPv6 == next.IsIPv6 && (next.CompareTo(last) <= 0 || last.Next().Equals(next));

    private static void AddSubnets(IpNumber first, IpNumber last, List<IpCidrRange> result) {
        while (true) {
            int prefix = first.IsIPv6 ? 128 : 32;
            while (prefix > 0 && first.IsNetworkStart(prefix - 1) && first.WithHostBitsSet(prefix - 1).CompareTo(last) <= 0) {
                prefix--;
            }
            result.Add(IpCidrRange.FromFirstAddress(first.ToAddress(), prefix));
            IpNumber end = first.WithHostBitsSet(prefix);
            if (end.CompareTo(last) >= 0) {
                return;
            }
            first = end.Next();
        }
    }

    private static (IpNumber First, IpNumber Last) ToRange(IpCidrRange subnet) {
        IpNumber first = IpNumber.FromExact(subnet.Network);
        return (first, first.WithHostBitsSet(subnet.PrefixLength));
    }

    private static bool TryParseRange(string? text, out IpNumber first, out IpNumber last) {
        first = last = default;
        string[] ends = (text ?? string.Empty).Split('-');
        if (ends.Length != 2) {
            if (!TryParse(text, out IpCidrRange subnet)) {
                return false;
            }
            (first, last) = ToRange(subnet);
            return true;
        }
        if (!TryParseAddress(ends[0].Trim(), out IPAddress? start) || !TryParseAddress(ends[1].Trim(), out IPAddress? end)) {
            return false;
        }
        first = IpNumber.From(start!);
        last = IpNumber.From(end!);
        if (first.IsIPv6 != last.IsIPv6) {
            // An IPv6 range can start before or end after the IPv4-mapped block.
            first = IpNumber.FromExact(start!);
            last = IpNumber.FromExact(end!);
        }
        return first.IsIPv6 == last.IsIPv6 && first.CompareTo(last) <= 0;
    }

    // IPAddress.Parse reads "10.1" as 10.0.0.1 and "010.0.0.1" as octal, which would silently give the wrong subnet.
    private static bool TryParseAddress(string text, out IPAddress? address) {
        address = null;
        // An IPv6 address can end in a dotted IPv4 address. A zone such as %eth0.1 or a closing bracket can follow it.
        string dotted = text.Split('%', ']')[0];
        dotted = dotted.Substring(dotted.LastIndexOf(':') + 1);
        if (text.IndexOf(':') < 0 || dotted.IndexOf('.') >= 0) {
            string[] octets = dotted.Split('.');
            if (octets.Length != 4 || octets.Any(octet => octet.Length > 1 && octet[0] == '0' ||
                !byte.TryParse(octet, NumberStyles.None, CultureInfo.InvariantCulture, out _))) {
                return false;
            }
        }
        return IPAddress.TryParse(text, out address);
    }

    private static bool TryParsePrefix(string text, int bits, out int prefix) {
        if (int.TryParse(text, NumberStyles.None, CultureInfo.InvariantCulture, out prefix)) {
            return prefix <= bits;
        }
        if (bits != 32 || !TryParseAddress(text, out IPAddress? mask) || text.IndexOf(':') >= 0) {
            return false;
        }
        ulong hostBits = ~IpNumber.From(mask!).Low & uint.MaxValue;
        if ((hostBits & (hostBits + 1)) != 0) {
            return false;
        }
        prefix = 32;
        for (; hostBits != 0; hostBits >>= 1) {
            prefix--;
        }
        return true;
    }

    private static IpAddressVisibility? GetScope(IpCidrRange subnet) {
        if (subnet.Network.IsIPv4MappedToIPv6) {
            subnet = new IpCidrRange(subnet.Network, subnet.PrefixLength);
        }
        return ScopeBlocks.Any(block => block.PrefixLength > subnet.PrefixLength && subnet.Contains(block))
            ? null
            : IpAddressClassifier.Classify(subnet.Network);
    }
}
