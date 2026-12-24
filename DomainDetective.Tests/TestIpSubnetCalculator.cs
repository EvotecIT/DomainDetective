using System;
using System.Collections.Generic;
using System.Linq;
using System.Numerics;
using DomainDetective.Network;

namespace DomainDetective.Tests;

public class TestIpSubnetCalculator {
    [Theory]
    [InlineData("192.168.1.77/26", "192.168.1.64/26", "255.255.255.192", "0.0.0.63", "192.168.1.65", "192.168.1.126", "192.168.1.127", 62)]
    [InlineData("10.20.30.40 255.255.240.0", "10.20.16.0/20", "255.255.240.0", "0.0.15.255", "10.20.16.1", "10.20.31.254", "10.20.31.255", 4094)]
    [InlineData("192.0.2.1/31", "192.0.2.0/31", "255.255.255.254", "0.0.0.1", "192.0.2.0", "192.0.2.1", null, 2)]
    [InlineData("192.0.2.1", "192.0.2.1/32", "255.255.255.255", "0.0.0.0", "192.0.2.1", "192.0.2.1", null, 1)]
    [InlineData("0.0.0.0/0", "0.0.0.0/0", "0.0.0.0", "255.255.255.255", "0.0.0.1", "255.255.255.254", "255.255.255.255", 4294967294)]
    public void DescribesIPv4(string text, string subnet, string mask, string wildcard, string first, string last, string? broadcast, long usable) {
        IpSubnetInfo info = IpSubnetCalculator.Describe(text);

        Assert.Equal((subnet, mask, wildcard, broadcast), (info.Subnet, info.SubnetMask, info.WildcardMask, info.BroadcastAddress));
        Assert.Equal((first, last, new BigInteger(usable)), (info.FirstUsableAddress, info.LastUsableAddress, info.UsableAddressCount));
    }

    [Fact]
    public void DescribesIPv6() {
        IpSubnetInfo info = IpSubnetCalculator.Describe("2001:db8:10::5/48");

        Assert.Equal("2001:db8:10::/48", info.Subnet);
        Assert.Equal("2001:db8:10:ffff:ffff:ffff:ffff:ffff", info.LastAddress);
        Assert.Equal(BigInteger.Pow(2, 80), info.AddressCount);
        Assert.Null(info.SubnetMask);
        Assert.Null(info.BroadcastAddress);
    }

    [Theory]
    [InlineData("10.1.0.0/16", IpAddressVisibility.Private)]
    [InlineData("8.8.8.0/24", IpAddressVisibility.Public)]
    [InlineData("fd00::/8", IpAddressVisibility.UniqueLocalV6)]
    [InlineData("0.0.0.0/0", null)]
    [InlineData("192.168.0.0/15", null)]
    [InlineData("::/0", null)]
    [InlineData("::fffe:0:0/95", null)]
    public void ScopeIsUnsetWhenASubnetSpansSeveral(string subnet, IpAddressVisibility? scope) =>
        Assert.Equal(scope, IpSubnetCalculator.Describe(subnet).Scope);

    [Theory]
    [InlineData("10/8")]
    [InlineData("10.1/16")]
    [InlineData("010.0.0.0/8")]
    [InlineData("::ffff:10.1.2.010")]
    [InlineData("192.0.2.0/33")]
    [InlineData("192.0.2.1/")]
    [InlineData("192.0.2.1//24")]
    [InlineData("/24")]
    [InlineData("192.0.2.0/-1")]
    [InlineData("192.0.2.0 255.0.255.0")]
    [InlineData("2001:db8::/129")]
    [InlineData("2001:db8::/255.255.0.0")]
    [InlineData("example.com")]
    [InlineData("")]
    [InlineData(null)]
    [InlineData("192.0.2.1]")]
    public void RejectsAmbiguousOrInvalidText(string? text) => Assert.False(IpSubnetCalculator.TryParse(text, out _));

    [Fact]
    public void SplitCoversTheSubnetInOrder() {
        IpCidrRange subnet = IpSubnetCalculator.Parse("192.168.1.0/24");
        int prefixLength = IpSubnetCalculator.GetPrefixLengthForCount(subnet, 3);

        Assert.Equal(new[] { "192.168.1.0/26", "192.168.1.64/26", "192.168.1.128/26", "192.168.1.192/26" },
            IpSubnetCalculator.Split(subnet, prefixLength).Select(part => part.ToString()));
        Assert.Throws<ArgumentOutOfRangeException>(() => IpSubnetCalculator.Split(subnet, 23));
        Assert.Throws<ArgumentOutOfRangeException>(() => IpSubnetCalculator.GetPrefixLengthForCount(subnet, 257));
    }

    [Fact]
    public void SplitKeepsIPv4MappedBlocksIPv6() {
        IpSubnetInfo[] parts = IpSubnetCalculator.Split(IpSubnetCalculator.Parse("::fffe:0:0/95"), 96)
            .Select(IpSubnetCalculator.Describe).ToArray();

        Assert.All(parts, part => Assert.Equal(("IPv6", 96, BigInteger.Pow(2, 32)), (part.AddressFamily, part.PrefixLength, part.AddressCount)));
        Assert.Equal(new[] { "::fffe:0:0", "::ffff:0:0" }.Select(System.Net.IPAddress.Parse), parts.Select(part => System.Net.IPAddress.Parse(part.NetworkAddress)));
    }

    [Fact]
    public void LargeIPv6SplitIsProducedOnDemand() {
        IpCidrRange subnet = IpSubnetCalculator.Parse("2001:db8::/32");

        Assert.Equal(BigInteger.Pow(2, 32), IpSubnetCalculator.CountSubnets(subnet, 64));
        Assert.Equal("2001:db8:0:2::/64", IpSubnetCalculator.Split(subnet, 64).ElementAt(2).ToString());
    }

    [Theory]
    [InlineData("10.0.0.128/25, 10.0.0.0/25, 10.0.0.7", "10.0.0.0/24")]
    [InlineData("10.0.1.0/24, 10.0.2.0/24", "10.0.1.0/24, 10.0.2.0/24")]
    [InlineData("192.0.2.10 - 192.0.2.20", "192.0.2.10/31, 192.0.2.12/30, 192.0.2.16/30, 192.0.2.20/32")]
    [InlineData("2001:db8:1::/48, 2001:db8::/48, 192.0.2.1", "192.0.2.1/32, 2001:db8::/47")]
    [InlineData("::fffe:ffff:ffff, ::ffff:0:0 - ::ffff:0:1", "0.0.0.0/31, ::fffe:ffff:ffff/128")]
    [InlineData("::fffe:ffff:0/112, ::fffe:0:0 - ::fffe:fffe:ffff", "::fffe:0:0/96")]
    [InlineData("0.0.0.0/1, 128.0.0.0/1, ::/1, 8000::/1", "0.0.0.0/0, ::/0")]
    [InlineData("2001:db8::ffff:ffff:ffff:ffff, 2001:db8:0:1::", "2001:db8::ffff:ffff:ffff:ffff/128, 2001:db8:0:1::/128")]
    public void MergeReturnsTheFewestSubnets(string entries, string expected) => Assert.Equal(expected,
        string.Join(", ", IpSubnetCalculator.Merge(entries.Split(',').Select(entry => entry.Trim()))));

    [Fact]
    public void MergeNamesTheInvalidEntry() {
        var exception = Assert.Throws<FormatException>(() => IpSubnetCalculator.Merge(new[] { "192.0.2.1", "192.0.2.9 - 192.0.2.1" }));

        Assert.Contains("192.0.2.9 - 192.0.2.1", exception.Message);
    }

    [Theory]
    [InlineData("10.1.2.3", "10.1.0.0/16, 10.0.0.0/8")]
    [InlineData("10.1.0.0/12", "10.0.0.0/8")]
    [InlineData("::ffff:10.1.2.3", "10.1.0.0/16, 10.0.0.0/8")]
    [InlineData("2001:db8::1", "")]
    public void MatchListsContainingSubnetsSmallestFirst(string address, string expected) {
        IpSubnetMatch match = IpSubnetCalculator.Match(IpSubnetCalculator.Parse(address),
            new[] { "10.0.0.0/8", "10.1.0.0/16", "192.168.0.0/16" }.Select(IpSubnetCalculator.Parse));

        Assert.Equal(expected, string.Join(", ", match.MatchingSubnets));
        Assert.Equal(expected.Length > 0, match.IsInside);
    }

    [Theory]
    [InlineData("::ffff:10.1.2.3", "::/0", true)]
    [InlineData("::ffff:10.1.2.0/120", "::fffe:0:0/95", true)]
    [InlineData("::ffff:10.1.2.3", "::fffe:0:0/96", false)]
    [InlineData("10.1.2.3", "::/0", false)]
    public void IPv4MappedAddressesMatchIPv6Subnets(string address, string subnet, bool expected) =>
        Assert.Equal(expected, IpSubnetCalculator.Parse(subnet).Contains(IpSubnetCalculator.Parse(address)));

    [Theory]
    [InlineData("[::ffff:192.0.2.1]", "192.0.2.1/32")]
    [InlineData("[2001:db8::1]", "2001:db8::1/128")]
    public void AcceptsAddressesInBrackets(string text, string expected) => Assert.Equal(expected, IpSubnetCalculator.Parse(text).ToString());

    [Fact]
    public void IPv4MappedInputKeepsMatchingAcrossFamilies() {
        IpCidrRange address = IpSubnetCalculator.Parse("::ffff:10.1.2.3");
        IpCidrRange[] subnets = new[] { "::/0", "::fffe:0:0/95", "10.0.0.0/8", "10.1.0.0/16" }.Select(IpSubnetCalculator.Parse).ToArray();

        Assert.Equal(new[] { "10.1.0.0/16", "10.0.0.0/8" }, IpSubnetCalculator.Match(address, subnets).MatchingSubnets.Take(2));
        Assert.Equal(4, IpSubnetCalculator.Match(IpSubnetCalculator.Split(address, 32).Single(), subnets).MatchingSubnets.Count);
    }

    [Fact]
    public void SplitIPv4MappedBlockContainsItsAddresses() {
        IpCidrRange mapped = IpSubnetCalculator.Split(IpSubnetCalculator.Parse("::fffe:0:0/95"), 96).Last();

        Assert.True(mapped.Contains(IpSubnetCalculator.Parse("::ffff:10.1.2.3")));
        Assert.True(IpSubnetCalculator.Parse("0.0.0.0/0").Contains(mapped));
        Assert.Equal(IpSubnetCalculator.Parse("10.0.0.0/8"), IpSubnetCalculator.Parse("::ffff:10.0.0.0/104"));
    }

    [Fact]
    public void MergeAcceptsRangesThatEnterTheIPv4MappedBlock() {
        IReadOnlyList<IpCidrRange> merged = IpSubnetCalculator.Merge(new[] { "::fffe:ffff:ffff - ::ffff:0:1" });

        Assert.Equal(new[] { "::fffe:ffff:ffff", "::ffff:0:0" }.Select(System.Net.IPAddress.Parse), merged.Select(subnet => subnet.Network));
        Assert.Equal(new[] { 128, 127 }, merged.Select(subnet => subnet.PrefixLength));
    }
}
