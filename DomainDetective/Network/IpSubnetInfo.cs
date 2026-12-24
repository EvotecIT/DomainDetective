using System.Collections.Generic;
using System.Numerics;

namespace DomainDetective.Network;

/// <summary>Describes one IPv4 or IPv6 subnet.</summary>
public sealed class IpSubnetInfo {
    internal IpSubnetInfo(IpCidrRange range) {
        Range = range;
    }

    /// <summary>The subnet in CIDR notation, for example 192.168.1.0/24.</summary>
    public string Subnet => Range.ToString();

    /// <summary>First address of the subnet.</summary>
    public string NetworkAddress => Range.Network.ToString();

    /// <summary>Number of leading bits shared by every address in the subnet.</summary>
    public int PrefixLength => Range.PrefixLength;

    /// <summary>"IPv4" or "IPv6".</summary>
    public string AddressFamily => Range.Network.AddressFamily == System.Net.Sockets.AddressFamily.InterNetworkV6 ? "IPv6" : "IPv4";

    /// <summary>IPv4 subnet mask, for example 255.255.255.0. Null for IPv6.</summary>
    public string? SubnetMask { get; internal set; }

    /// <summary>IPv4 wildcard mask as used in access lists, for example 0.0.0.255. Null for IPv6.</summary>
    public string? WildcardMask { get; internal set; }

    /// <summary>IPv4 broadcast address. Null for IPv6, /31 and /32, which have none.</summary>
    public string? BroadcastAddress { get; internal set; }

    /// <summary>First address that can be assigned to a host.</summary>
    public string FirstUsableAddress { get; internal set; } = string.Empty;

    /// <summary>Last address that can be assigned to a host.</summary>
    public string LastUsableAddress { get; internal set; } = string.Empty;

    /// <summary>Last address of the subnet.</summary>
    public string LastAddress { get; internal set; } = string.Empty;

    /// <summary>Number of addresses in the subnet.</summary>
    public BigInteger AddressCount { get; internal set; }

    /// <summary>Number of addresses that can be assigned to hosts.</summary>
    public BigInteger UsableAddressCount { get; internal set; }

    /// <summary>Routing scope, such as public or private. Null when the subnet spans more than one scope.</summary>
    public IpAddressVisibility? Scope { get; internal set; }

    internal IpCidrRange Range { get; }

    /// <inheritdoc />
    public override string ToString() => Subnet;
}

/// <summary>Tells whether an address or subnet lies inside any of a list of subnets.</summary>
public sealed class IpSubnetMatch {
    internal IpSubnetMatch(string address, IReadOnlyList<string> matchingSubnets) {
        Address = address;
        MatchingSubnets = matchingSubnets;
    }

    /// <summary>The address or subnet that was checked.</summary>
    public string Address { get; }

    /// <summary>True when at least one subnet contains the whole of <see cref="Address"/>.</summary>
    public bool IsInside => MatchingSubnets.Count > 0;

    /// <summary>Subnets that contain it, smallest first.</summary>
    public IReadOnlyList<string> MatchingSubnets { get; }
}
