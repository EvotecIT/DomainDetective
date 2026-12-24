using System;
using System.Globalization;
using System.Numerics;
using ConsoleMonster.Layout;
using ConsoleMonster.Styling;
using ConsoleMonster.Widgets;
using DomainDetective.Network;

namespace DomainDetective.Reports.Console;

/// <summary>Draws a subnet, or which subnets an address belongs to.</summary>
public static class SubnetConsoleView {
    /// <summary>The addresses and size of a subnet.</summary>
    public static IWidget Build(IpSubnetInfo subnet) {
        if (subnet == null) throw new ArgumentNullException(nameof(subnet));
        return new Rows { Gap = 1 }
            .Add(new HeaderBar(subnet.Subnet) { Subtitle = $"{subnet.AddressFamily} subnet", Detail = subnet.Scope?.ToString() })
            .Add(ViewParts.Pair(
                new Panel(ViewParts.Details(("Network", subnet.NetworkAddress), ("First usable", subnet.FirstUsableAddress), ("Last usable", subnet.LastUsableAddress),
                    ("Broadcast", subnet.BroadcastAddress), ("Last address", subnet.BroadcastAddress == null ? subnet.LastAddress : null)), "Addresses"),
                new Panel(ViewParts.Details(("Addresses", Count(subnet.AddressCount)), ("Usable", Count(subnet.UsableAddressCount)),
                    ("Subnet mask", subnet.SubnetMask), ("Wildcard mask", subnet.WildcardMask)), "Size")));
    }

    /// <summary>Whether an address or subnet lies inside any of the subnets it was compared with.</summary>
    public static IWidget Build(IpSubnetMatch match) {
        if (match == null) throw new ArgumentNullException(nameof(match));
        return new Panel(ViewParts.Finding(match.IsInside ? StatusKind.Pass : StatusKind.Fail,
            match.IsInside ? $"{match.Address} is inside {ViewParts.Plural(match.MatchingSubnets.Count, "subnet")}." : $"{match.Address} is not inside any of the subnets.",
            string.Empty, string.Join("\n", match.MatchingSubnets)), "Subnet match");
    }

    private static string Count(BigInteger count) => count.ToString("N0", CultureInfo.InvariantCulture);
}
