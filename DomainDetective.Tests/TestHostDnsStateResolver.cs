using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using DnsClientX;
using DomainDetective.Network;

namespace DomainDetective.Tests;

public class TestHostDnsStateResolver {
    private const string Host = "www.example.test";

    private static DnsAnswer Record(string owner, DnsRecordType type, string data, int ttl = 300) =>
        new() { Name = owner, Type = type, DataRaw = data, TTL = ttl };

    private static DnsResponse Response(DnsResponseCode status, params DnsAnswer[] answers) => new() {
        Status = status,
        Answers = answers,
        Authorities = Array.Empty<DnsAnswer>(),
        Additional = Array.Empty<DnsAnswer>()
    };

    private static HostDnsStateResolver Create(Func<string, DnsRecordType, DnsResponse> answer) {
        var resolver = new HostDnsStateResolver();
        resolver.DnsConfiguration.QueryDnsResponseOverride = (name, type, _) => Task.FromResult(answer(name, type));
        return resolver;
    }

    private static HostDnsStateResolver CreateAddresses(string? a, string? aaaa) => Create((name, type) =>
        type == DnsRecordType.A && a != null ? Response(DnsResponseCode.NoError, Record(name, type, a))
        : type == DnsRecordType.AAAA && aaaa != null ? Response(DnsResponseCode.NoError, Record(name, type, aaaa))
        : Response(DnsResponseCode.NoError));

    [Fact]
    public async Task PublicAddressesResolve() {
        await AssertPublicAddressesResolve("WWW.Example.Test.");
    }

    [Theory]
    [InlineData(true, HostDnsState.Resolves)]
    [InlineData(false, HostDnsState.DanglingCname)]
    public async Task AliasesMissingFromTheAddressAnswerAreLookedUp(bool targetExists, HostDnsState expected) {
        int aliasQueries = 0;
        var resolver = Create((name, type) => {
            if (type == DnsRecordType.CNAME) {
                aliasQueries++;
                return name == Host ? Response(DnsResponseCode.NoError, Record(name, type, "shop.example.net."))
                    : Response(targetExists ? DnsResponseCode.NoError : DnsResponseCode.NXDomain);
            }
            // The answer has only the requested type, as DnsClientX returns it by default.
            return !targetExists ? Response(DnsResponseCode.NXDomain)
                : type == DnsRecordType.A ? Response(DnsResponseCode.NoError, Record("shop.example.net", type, "192.0.2.10"))
                : Response(DnsResponseCode.NoError);
        });

        HostDnsStateResult result = await resolver.ResolveAsync(Host);

        Assert.Equal(expected, result.State);
        Assert.Equal(new[] { "shop.example.net" }, result.CnameChain);
        Assert.Equal("shop.example.net", result.FinalTarget);
        Assert.Equal(2, aliasQueries);
    }

    [Fact]
    public async Task AFailedAliasLookupIsNotADanglingName() {
        var resolver = Create((name, type) => type != DnsRecordType.CNAME ? Response(DnsResponseCode.NXDomain)
            : name.StartsWith("app.", StringComparison.Ordinal) ? Response(DnsResponseCode.ServerFailure)
            : Response(DnsResponseCode.NoError, Record(name, type, "app.azurewebsites.net")));

        HostDnsStateResult result = await resolver.ResolveAsync(Host);

        Assert.Equal(HostDnsState.ServerFailure, result.State);
        Assert.Equal("app.azurewebsites.net", result.FinalTarget);
        Assert.Single(result.Errors);
    }

    [Fact]
    public async Task UnicodeRootSeparatorIsDropped() {
        await AssertPublicAddressesResolve("www.example.test\u3002");
    }

    private static async Task AssertPublicAddressesResolve(string hostName) {
        var resolver = Create((name, type) => type == DnsRecordType.A
            ? Response(DnsResponseCode.NoError, Record(name, type, "192.0.2.10", 600), Record(name, type, "198.51.100.10", 120))
            : Response(DnsResponseCode.NoError, Record(name, type, "2001:db8::10", 900)));

        HostDnsStateResult result = await resolver.ResolveAsync(hostName);

        Assert.Equal(HostDnsState.Resolves, result.State);
        Assert.Equal("resolves", result.StateCode);
        Assert.Equal(Host, result.HostName);
        Assert.Equal(Host, result.FinalTarget);
        Assert.Empty(result.CnameChain);
        Assert.Equal(DnsResponseCode.NoError, result.ResponseCode);
        Assert.Equal(new[] { "192.0.2.10", "198.51.100.10", "2001:db8::10" }, result.Addresses.Select(a => a.Address));
        Assert.All(result.Addresses, address => Assert.False(address.IsInternal));
        Assert.Equal(DnsRecordType.AAAA, result.Addresses[2].RecordType);
        Assert.Equal(120, result.TtlSeconds);
        Assert.Empty(result.Errors);
    }

    [Theory]
    [InlineData("10.20.30.40", null, IpAddressVisibility.Private)]
    [InlineData("172.16.0.1", null, IpAddressVisibility.Private)]
    [InlineData("127.0.0.1", null, IpAddressVisibility.Loopback)]
    [InlineData("169.254.10.1", null, IpAddressVisibility.LinkLocal)]
    [InlineData("100.64.0.1", null, IpAddressVisibility.Shared)]
    [InlineData("100.127.255.254", null, IpAddressVisibility.Shared)]
    [InlineData("0.0.0.0", null, IpAddressVisibility.Reserved)]
    [InlineData(null, "fd12:3456:789a::1", IpAddressVisibility.UniqueLocalV6)]
    [InlineData(null, "fc00::1", IpAddressVisibility.UniqueLocalV6)]
    [InlineData(null, "fe80::1", IpAddressVisibility.LinkLocal)]
    [InlineData(null, "::1", IpAddressVisibility.Loopback)]
    public async Task InternalAddressesResolveInternalOnly(string? a, string? aaaa, IpAddressVisibility visibility) {
        HostDnsStateResult result = await CreateAddresses(a, aaaa).ResolveAsync(Host);

        Assert.Equal(HostDnsState.ResolvesInternalOnly, result.State);
        HostDnsAddress address = Assert.Single(result.Addresses);
        Assert.Equal(visibility, address.Visibility);
        Assert.True(address.IsInternal);
    }

    [Theory]
    [InlineData("100.63.255.255")]
    [InlineData("100.128.0.1")]
    public async Task AddressesJustOutsideSharedSpaceArePublic(string a) {
        HostDnsStateResult result = await CreateAddresses(a, null).ResolveAsync(Host);

        Assert.Equal(HostDnsState.Resolves, result.State);
        Assert.Equal(IpAddressVisibility.Public, Assert.Single(result.Addresses).Visibility);
    }

    [Theory]
    [InlineData("192.0.2.10", "fd00::10")]
    [InlineData("100.64.1.1", "2001:db8::1")]
    public async Task PublicAndInternalAddressesResolveMixed(string a, string aaaa) {
        HostDnsStateResult result = await CreateAddresses(a, aaaa).ResolveAsync(Host);

        Assert.Equal(HostDnsState.ResolvesMixed, result.State);
        Assert.Equal("resolves-mixed", result.StateCode);
        Assert.Equal(2, result.Addresses.Count);
    }

    [Fact]
    public async Task MissingNameIsNxDomainWithNegativeTtl() {
        var resolver = Create((_, _) => new DnsResponse {
            Status = DnsResponseCode.NXDomain,
            Answers = Array.Empty<DnsAnswer>(),
            Authorities = new[] {
                Record("example.test", DnsRecordType.SOA, "ns1.example.test. hostmaster.example.test. 1 7200 3600 1209600 300", 3600)
            },
            Additional = Array.Empty<DnsAnswer>()
        });

        HostDnsStateResult result = await resolver.ResolveAsync(Host);

        Assert.Equal(HostDnsState.NxDomain, result.State);
        Assert.Equal(DnsResponseCode.NXDomain, result.ResponseCode);
        Assert.Equal(300, result.TtlSeconds);
        Assert.Empty(result.Addresses);
        Assert.False(result.PossibleTakeover);
    }

    [Fact]
    public async Task ExistingNameWithoutAddressesIsNoAddress() {
        HostDnsStateResult result = await CreateAddresses(null, null).ResolveAsync(Host);

        Assert.Equal(HostDnsState.NoAddress, result.State);
        Assert.Equal(DnsResponseCode.NoError, result.ResponseCode);
        Assert.Empty(result.CnameChain);
    }

    [Fact]
    public async Task CnameToExistingNameWithoutAddressesIsNoAddress() {
        var resolver = Create((name, _) => Response(DnsResponseCode.NoError, Record(name, DnsRecordType.CNAME, "empty.example.test.")));

        HostDnsStateResult result = await resolver.ResolveAsync(Host);

        Assert.Equal(HostDnsState.NoAddress, result.State);
        Assert.Equal(new[] { "empty.example.test" }, result.CnameChain);
        Assert.Equal("empty.example.test", result.FinalTarget);
    }

    [Fact]
    public async Task CnameChainIsFollowedToTheAddresses() {
        var resolver = Create((name, type) => Response(DnsResponseCode.NoError,
            Record(name, DnsRecordType.CNAME, "edge.example.test.", 3600),
            Record("edge.example.test", DnsRecordType.CNAME, "origin.example.test.", 60),
            Record("origin.example.test", type, type == DnsRecordType.A ? "203.0.113.5" : "2001:db8::5", 900)));

        HostDnsStateResult result = await resolver.ResolveAsync(Host);

        Assert.Equal(HostDnsState.Resolves, result.State);
        Assert.Equal(new[] { "edge.example.test", "origin.example.test" }, result.CnameChain);
        Assert.Equal("origin.example.test", result.FinalTarget);
        Assert.Equal(2, result.Addresses.Count);
        Assert.Equal(60, result.TtlSeconds);
        Assert.Null(result.PlatformSuffix);
    }

    [Fact]
    public async Task OwnerlessAnswersAreReadAsOneAliasAndItsAddresses() {
        var resolver = Create((_, type) => Response(DnsResponseCode.NoError,
            new DnsAnswer { Type = DnsRecordType.CNAME, DataRaw = "edge.example.test." },
            new DnsAnswer { Type = type, DataRaw = type == DnsRecordType.A ? "192.0.2.7" : "2001:db8::7" }));

        HostDnsStateResult result = await resolver.ResolveAsync(Host);

        Assert.Equal(HostDnsState.Resolves, result.State);
        Assert.Equal(new[] { "edge.example.test" }, result.CnameChain);
        Assert.False(result.CnameLoopDetected);
        Assert.Equal(2, result.Addresses.Count);
    }

    [Fact]
    public async Task CnameToMissingPlatformTargetIsPossibleTakeover() {
        var resolver = Create((name, _) => Response(DnsResponseCode.NXDomain,
            Record(name, DnsRecordType.CNAME, "retired-app.azurewebsites.net.")));

        HostDnsStateResult result = await resolver.ResolveAsync(Host);

        Assert.Equal(HostDnsState.DanglingCname, result.State);
        Assert.Equal("dangling-cname", result.StateCode);
        Assert.Equal(DnsResponseCode.NXDomain, result.ResponseCode);
        Assert.Equal("retired-app.azurewebsites.net", result.FinalTarget);
        Assert.Equal("azurewebsites.net", result.PlatformSuffix);
        Assert.True(result.PossibleTakeover);
    }

    [Fact]
    public async Task CnameToMissingOrdinaryTargetIsDanglingWithoutTakeoverLead() {
        var resolver = Create((name, _) => Response(DnsResponseCode.NXDomain,
            Record(name, DnsRecordType.CNAME, "old.example.test."),
            Record("old.example.test", DnsRecordType.CNAME, "gone.example.test.")));

        HostDnsStateResult result = await resolver.ResolveAsync(Host);

        Assert.Equal(HostDnsState.DanglingCname, result.State);
        Assert.Equal(new[] { "old.example.test", "gone.example.test" }, result.CnameChain);
        Assert.Null(result.PlatformSuffix);
        Assert.False(result.PossibleTakeover);
    }

    [Fact]
    public async Task CustomPlatformSuffixesReplaceTheBundledList() {
        var resolver = Create((name, _) => Response(DnsResponseCode.NXDomain,
            Record(name, DnsRecordType.CNAME, "tenant.apps.platform.example.")));
        resolver.PlatformSuffixes = new[] { "platform.example", "apps.platform.example" };

        HostDnsStateResult result = await resolver.ResolveAsync(Host);

        Assert.Equal("apps.platform.example", result.PlatformSuffix);
        Assert.True(result.PossibleTakeover);
    }

    [Fact]
    public async Task ResolvingCnameOnPlatformKeepsSuffixWithoutTakeoverLead() {
        var resolver = Create((name, type) => Response(DnsResponseCode.NoError,
            Record(name, DnsRecordType.CNAME, "site.github.io."),
            Record("site.github.io", type, type == DnsRecordType.A ? "192.0.2.80" : "2001:db8::80")));

        HostDnsStateResult result = await resolver.ResolveAsync(Host);

        Assert.Equal(HostDnsState.Resolves, result.State);
        Assert.Equal("github.io", result.PlatformSuffix);
        Assert.False(result.PossibleTakeover);
    }

    [Theory]
    [InlineData(DnsResponseCode.ServerFailure)]
    [InlineData(DnsResponseCode.Refused)]
    public async Task ResolverFailureIsServerFailure(DnsResponseCode status) {
        HostDnsStateResult result = await Create((_, _) => Response(status)).ResolveAsync(Host);

        Assert.Equal(HostDnsState.ServerFailure, result.State);
        Assert.Equal(status, result.ResponseCode);
        Assert.Equal(2, result.Errors.Count);
    }

    [Fact]
    public async Task EmptyAnswerBesideFailureIsNotTreatedAsNoAddress() {
        var resolver = Create((_, type) => Response(type == DnsRecordType.A ? DnsResponseCode.ServerFailure : DnsResponseCode.NoError));

        HostDnsStateResult result = await resolver.ResolveAsync(Host);

        Assert.Equal(HostDnsState.ServerFailure, result.State);
    }

    [Fact]
    public async Task AddressesSurviveFailureOfTheOtherFamily() {
        var resolver = Create((name, type) => type == DnsRecordType.A
            ? Response(DnsResponseCode.NoError, Record(name, type, "192.0.2.20"))
            : Response(DnsResponseCode.ServerFailure));

        HostDnsStateResult result = await resolver.ResolveAsync(Host);

        Assert.Equal(HostDnsState.Resolves, result.State);
        Assert.Single(result.Addresses);
        Assert.Contains(result.Errors, error => error.Contains("AAAA"));
    }

    [Fact]
    public async Task SlowQueryIsTimeout() {
        var resolver = new HostDnsStateResolver { QueryTimeout = TimeSpan.FromMilliseconds(50) };
        resolver.DnsConfiguration.QueryDnsResponseOverride = async (_, _, token) => {
            await Task.Delay(Timeout.Infinite, token);
            return Response(DnsResponseCode.NoError);
        };

        HostDnsStateResult result = await resolver.ResolveAsync(Host);

        Assert.Equal(HostDnsState.Timeout, result.State);
        Assert.Null(result.ResponseCode);
    }

    [Fact]
    public async Task ResolverReportedTimeoutIsTimeout() {
        var resolver = new HostDnsStateResolver();
        resolver.DnsConfiguration.QueryDnsResponseOverride = (_, _, _) =>
            throw new DnsQueryException(DnsQueryErrorCode.Timeout, "No response from the server.", null!, null!);

        HostDnsStateResult result = await resolver.ResolveAsync(Host);

        Assert.Equal(HostDnsState.Timeout, result.State);
    }

    [Fact]
    public async Task CallerCancellationIsNotReportedAsTimeout() {
        var resolver = new HostDnsStateResolver();
        resolver.DnsConfiguration.QueryDnsResponseOverride = async (_, _, token) => {
            await Task.Delay(Timeout.Infinite, token);
            return Response(DnsResponseCode.NoError);
        };
        using var cancellation = new CancellationTokenSource(TimeSpan.FromMilliseconds(50));

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => resolver.ResolveAsync(Host, cancellation.Token));
    }

    [Fact]
    public async Task CnameLoopIsNoAddress() {
        var resolver = Create((name, _) => Response(DnsResponseCode.NoError,
            Record(name, DnsRecordType.CNAME, "a.example.test."),
            Record("a.example.test", DnsRecordType.CNAME, "b.example.test."),
            Record("b.example.test", DnsRecordType.CNAME, "a.example.test.")));

        HostDnsStateResult result = await resolver.ResolveAsync(Host);

        Assert.Equal(HostDnsState.NoAddress, result.State);
        Assert.True(result.CnameLoopDetected);
        Assert.Equal(new[] { "a.example.test", "b.example.test" }, result.CnameChain);
        Assert.Contains(result.Errors, error => error.Contains("loops"));
    }

    [Fact]
    public async Task CnameLoopBesideFailureIsTheFailure() {
        var resolver = Create((name, type) => type == DnsRecordType.A
            ? Response(DnsResponseCode.NoError,
                Record(name, DnsRecordType.CNAME, "a.example.test."),
                Record("a.example.test", DnsRecordType.CNAME, name + "."))
            : Response(DnsResponseCode.ServerFailure));

        HostDnsStateResult result = await resolver.ResolveAsync(Host);

        Assert.Equal(HostDnsState.ServerFailure, result.State);
        Assert.True(result.CnameLoopDetected);
    }

    [Fact]
    public async Task DisagreeingChainsKeepOnlyTheAddressesOfTheReportedTarget() {
        var resolver = Create((name, type) => type == DnsRecordType.A
            ? Response(DnsResponseCode.NoError,
                Record(name, DnsRecordType.CNAME, "v4.example.test."),
                Record("v4.example.test", type, "192.0.2.4"))
            : Response(DnsResponseCode.NoError,
                Record(name, DnsRecordType.CNAME, "v6.example.test."),
                Record("v6.example.test", type, "2001:db8::6")));

        HostDnsStateResult result = await resolver.ResolveAsync(Host);

        Assert.Equal(HostDnsState.Resolves, result.State);
        Assert.Equal("v4.example.test", result.FinalTarget);
        Assert.Equal("192.0.2.4", Assert.Single(result.Addresses).Address);
        Assert.Contains(result.Errors, error => error.Contains("disagree"));
    }

    [Fact]
    public async Task NxDomainFromADisagreeingChainIsNotAppliedToTheReportedTarget() {
        var resolver = Create((name, type) => type == DnsRecordType.A
            ? Response(DnsResponseCode.NoError, Record(name, DnsRecordType.CNAME, "live.platform.example."))
            : Response(DnsResponseCode.NXDomain, Record(name, DnsRecordType.CNAME, "gone.example.test.")));
        resolver.PlatformSuffixes = new[] { "platform.example" };

        HostDnsStateResult result = await resolver.ResolveAsync(Host);

        Assert.Equal(HostDnsState.Unknown, result.State);
        Assert.Equal("live.platform.example", result.FinalTarget);
        Assert.False(result.PossibleTakeover);
    }

    [Fact]
    public async Task UnicodeNamesMatchPunycodeOwners() {
        var resolver = Create((name, type) => Response(DnsResponseCode.NoError,
            Record("xn--bcher-kva.example.test", DnsRecordType.CNAME, "edge.example.test."),
            Record("edge.example.test", type, type == DnsRecordType.A ? "192.0.2.3" : "2001:db8::3")));

        HostDnsStateResult result = await resolver.ResolveAsync("bücher.example.test");

        Assert.Equal(HostDnsState.Resolves, result.State);
        Assert.Equal("xn--bcher-kva.example.test", result.HostName);
        Assert.Equal(new[] { "edge.example.test" }, result.CnameChain);
    }

    [Fact]
    public async Task AmbiguousCnameIsUnknown() {
        var resolver = Create((name, _) => Response(DnsResponseCode.NoError,
            Record(name, DnsRecordType.CNAME, "one.example.test."),
            Record(name, DnsRecordType.CNAME, "two.example.test.")));

        HostDnsStateResult result = await resolver.ResolveAsync(Host);

        Assert.Equal(HostDnsState.Unknown, result.State);
        Assert.Contains(result.Errors, error => error.Contains("more than one CNAME"));
    }

    [Fact]
    public async Task AgreeingChainTtlsUseTheShorterOne() {
        var resolver = Create((name, type) => Response(DnsResponseCode.NoError,
            Record(name, DnsRecordType.CNAME, "edge.example.test.", type == DnsRecordType.A ? 3600 : 30),
            Record("edge.example.test", type, type == DnsRecordType.A ? "192.0.2.9" : "2001:db8::9", 600)));

        HostDnsStateResult result = await resolver.ResolveAsync(Host);

        Assert.Equal(30, result.TtlSeconds);
    }

    [Fact]
    public async Task NoAddressTtlUsesTheShorterNegativeAnswer() {
        var resolver = Create((_, type) => new DnsResponse {
            Status = DnsResponseCode.NoError,
            Answers = Array.Empty<DnsAnswer>(),
            Authorities = new[] {
                Record("example.test", DnsRecordType.SOA,
                    $"ns1.example.test. hostmaster.example.test. 1 7200 3600 1209600 {(type == DnsRecordType.A ? 3600 : 60)}", 7200)
            },
            Additional = Array.Empty<DnsAnswer>()
        });

        HostDnsStateResult result = await resolver.ResolveAsync(Host);

        Assert.Equal(HostDnsState.NoAddress, result.State);
        Assert.Equal(60, result.TtlSeconds);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(30)]
    public async Task OutOfRangeQueryTimeoutIsRejected(int days) {
        var resolver = new HostDnsStateResolver { QueryTimeout = TimeSpan.FromDays(days) };

        await Assert.ThrowsAsync<ArgumentOutOfRangeException>(() => resolver.ResolveAsync(Host));
    }

    [Fact]
    public async Task OverlongCnameChainIsUnknown() {
        var resolver = Create((name, type) => {
            var answers = new List<DnsAnswer>();
            string owner = name;
            for (int i = 1; i <= 5; i++) {
                string target = $"hop{i}.example.test";
                answers.Add(Record(owner, DnsRecordType.CNAME, target + "."));
                owner = target;
            }
            answers.Add(Record(owner, type, type == DnsRecordType.A ? "192.0.2.1" : "2001:db8::1"));
            return Response(DnsResponseCode.NoError, answers.ToArray());
        });
        resolver.MaxCnameDepth = 3;

        HostDnsStateResult result = await resolver.ResolveAsync(Host);

        Assert.Equal(HostDnsState.Unknown, result.State);
        Assert.True(result.CnameChainTooLong);
        Assert.Equal(3, result.CnameChain.Count);
        Assert.Empty(result.Addresses);
    }

    [Theory]
    [InlineData("")]
    [InlineData("   ")]
    [InlineData("*.example.test")]
    [InlineData("bad name.example.test")]
    public async Task InvalidNamesAreUnknownWithoutQueries(string hostName) {
        int queries = 0;
        var resolver = Create((_, _) => {
            Interlocked.Increment(ref queries);
            return Response(DnsResponseCode.NoError);
        });

        HostDnsStateResult result = await resolver.ResolveAsync(hostName);

        Assert.Equal(HostDnsState.Unknown, result.State);
        Assert.NotEmpty(result.Errors);
        Assert.Equal(0, queries);
    }

    [Theory]
    [InlineData("192.0.2.1", HostDnsState.Resolves)]
    [InlineData("10.1.2.3", HostDnsState.ResolvesInternalOnly)]
    [InlineData("[fd00::1]", HostDnsState.ResolvesInternalOnly)]
    public async Task AddressLiteralsAreClassifiedWithoutQueries(string hostName, HostDnsState expected) {
        int queries = 0;
        var resolver = Create((_, _) => {
            Interlocked.Increment(ref queries);
            return Response(DnsResponseCode.NoError);
        });

        HostDnsStateResult result = await resolver.ResolveAsync(hostName);

        Assert.Equal(expected, result.State);
        Assert.Equal(0, queries);
    }

    [Fact]
    public async Task BatchKeepsInputOrderAndBoundsConcurrency() {
        int inFlight = 0;
        int peak = 0;
        var resolver = new HostDnsStateResolver { MaxConcurrency = 2 };
        resolver.DnsConfiguration.QueryDnsResponseOverride = async (name, type, token) => {
            int now = Interlocked.Increment(ref inFlight);
            InterlockedMax(ref peak, now);
            try {
                await Task.Delay(10, token);
                return name.StartsWith("missing", StringComparison.Ordinal)
                    ? Response(DnsResponseCode.NXDomain)
                    : Response(DnsResponseCode.NoError, Record(name, type, type == DnsRecordType.A ? "192.0.2.1" : "2001:db8::1"));
            } finally {
                Interlocked.Decrement(ref inFlight);
            }
        };
        string[] names = Enumerable.Range(0, 12)
            .Select(i => i % 3 == 0 ? $"missing{i}.example.test" : $"host{i}.example.test")
            .ToArray();

        IReadOnlyList<HostDnsStateResult> results = await resolver.ResolveManyAsync(names);

        Assert.Equal(names, results.Select(result => result.HostName));
        Assert.All(results, result => Assert.Equal(
            result.HostName.StartsWith("missing", StringComparison.Ordinal) ? HostDnsState.NxDomain : HostDnsState.Resolves,
            result.State));
        // Two names in flight, each running its A and AAAA queries together.
        Assert.InRange(peak, 1, 4);
    }

    [Fact]
    public async Task BatchReportsInvalidNamesInPlace() {
        IReadOnlyList<HostDnsStateResult> results = await CreateAddresses("192.0.2.1", null)
            .ResolveManyAsync(new[] { "a.example.test", "not valid", "b.example.test" });

        Assert.Equal(new[] { HostDnsState.Resolves, HostDnsState.Unknown, HostDnsState.Resolves }, results.Select(r => r.State));
    }

    [Fact]
    public void StateCodesAreStableAndRoundTrip() {
        var expected = new Dictionary<HostDnsState, string> {
            [HostDnsState.Unknown] = "unknown",
            [HostDnsState.Resolves] = "resolves",
            [HostDnsState.ResolvesInternalOnly] = "resolves-internal-only",
            [HostDnsState.ResolvesMixed] = "resolves-mixed",
            [HostDnsState.NxDomain] = "nxdomain",
            [HostDnsState.NoAddress] = "no-address",
            [HostDnsState.DanglingCname] = "dangling-cname",
            [HostDnsState.ServerFailure] = "server-failure",
            [HostDnsState.Timeout] = "timeout"
        };

        Assert.Equal(Enum.GetValues(typeof(HostDnsState)).Length, expected.Count);
        foreach (KeyValuePair<HostDnsState, string> pair in expected) {
            Assert.Equal(pair.Value, HostDnsStateCodes.GetCode(pair.Key));
            Assert.True(HostDnsStateCodes.TryParse(pair.Value.ToUpperInvariant(), out HostDnsState parsed));
            Assert.Equal(pair.Key, parsed);
            Assert.False(string.IsNullOrWhiteSpace(HostDnsStateCodes.GetDescription(pair.Key)));
        }
        Assert.False(HostDnsStateCodes.TryParse("gone", out HostDnsState fallback));
        Assert.Equal(HostDnsState.Unknown, fallback);
    }

    private static void InterlockedMax(ref int target, int value) {
        int current;
        while (value > (current = Volatile.Read(ref target)) &&
               Interlocked.CompareExchange(ref target, value, current) != current) {
        }
    }
}
