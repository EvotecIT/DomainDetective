using System;
using System.Net;
using System.Threading;
using System.Threading.Tasks;
using DnsClientX;
using Xunit;

namespace DomainDetective.Tests;

public class TestSpfVoidLookups {
    [Theory]
    [InlineData("v=spf1 a:gone1.test mx:gone2.test -all", 2, false)]
    [InlineData("v=spf1 a:gone1.test mx:gone2.test exists:gone3.test -all", 3, true)]
    [InlineData("v=spf1 a:gone1.test mx:gone2.test include:partner.test -all", 3, true)]
    [InlineData("v=spf1 a:live.test a:ipv6.test exists:%{i}.gone.test include:%{d2}.gone.test ptr a:broken.test -all", 0, false)]
    [InlineData("v=spf1 a:gone1.test include:gone2.test -all", 2, false)]
    [InlineData("v=spf1 -exists:live.test a:gone1.test a:gone2.test a:gone3.test -all", 0, false)]
    [InlineData("v=spf1 include:everyone.test a:gone1.test a:gone2.test a:gone3.test -all", 0, false)]
    [InlineData("v=spf1 include:almost-everyone.test a:gone1.test a:gone2.test a:gone3.test -all", 3, true)]
    [InlineData("v=spf1 include:mixed.test a:gone5.test -all", 2, false)]
    [InlineData("v=spf1 -a:both.test/0//0 a:gone1.test a:gone2.test a:gone3.test -all", 0, false)]
    [InlineData("v=spf1 a:gone1.test include:no-policy.test a:gone2.test a:gone3.test -all", 1, false)]
    [InlineData("v=spf1 a:gone1.test a:gone2.test a:gone3.test redirect=no-policy.test", 3, true)]
    [InlineData("v=spf1 include:harmless.test a:gone1.test a:gone2.test a:gone3.test -all", 0, false)]
    [InlineData("v=spf1 a:alias.test mx:alias.test exists:alias.test -all", 0, false)]
    [InlineData("v=spf1 a:live.test -all a:gone1.test a:gone2.test a:gone3.test", 0, false)]
    public async Task NamesWithoutAnswersCountTowardTheLimit(string record, int count, bool exceeded) {
        using var health = CreateHealthCheck();

        await health.CheckSPF(record);

        Assert.Equal(count, health.SpfAnalysis.VoidLookups.Count);
        Assert.Equal(exceeded, health.SpfAnalysis.ExceedsVoidLookups);
        Assert.Equal(exceeded, health.SpfAnalysis.Advisory.Contains("find nothing"));
        Assert.Equal(exceeded, health.SpfAnalysis.Assessments.Exists(item => item.Code == SpfCodes.VoidLookupsExceeded && item.Message.Contains("gone1.test")));
    }

    [Theory]
    [InlineData("v=spf1 a:live.test a:live.test a:live.test ip6:2001:db8::/32 -all", "for IPv6 senders")]
    [InlineData("v=spf1 a:ipv6.test a:ipv6.test a:ipv6.test ip4:192.0.2.0/24 -all", "for IPv4 senders")]
    [InlineData("v=spf1 a:live.test a:live.test a:live.test -all", null)]
    [InlineData("v=spf1 ip4:0.0.0.0/0 ip6:::/0 a:gone1.test a:gone2.test a:gone3.test -all", null)]
    public async Task SendersOfOneAddressFamilyCountWhenThePolicyAllowsThem(string record, string? senders) {
        using var health = CreateHealthCheck();

        await health.CheckSPF(record);

        Assert.Equal(senders != null, health.SpfAnalysis.ExceedsVoidLookups);
        Assert.Equal(senders != null, health.SpfAnalysis.Assessments.Exists(item => item.Code == SpfCodes.VoidLookupsExceeded && item.Message.Contains(senders!)));
    }

    [Theory]
    [InlineData("v=spf1 exists:%{i}.one.test -all", false)]
    [InlineData("v=spf1 exists:%{i}.one.test a:gone1.test a:gone2.test -all", true)]
    [InlineData("v=spf1 include:%{d2}.one.test -all", true)]
    [InlineData("v=spf1 a:broken.test ptr a:gone1.test -all", true)]
    public async Task NamesThatCannotBeCheckedLeaveTheLimitOpen(string record, bool inconclusive) {
        using var health = CreateHealthCheck();

        await health.CheckSPF(record);

        Assert.False(health.SpfAnalysis.ExceedsVoidLookups);
        Assert.Equal(inconclusive, health.SpfAnalysis.VoidLookupsInconclusive);
    }

    [Theory]
    [InlineData("v=spf1 include:gone1.test a:gone2.test a:gone3.test -all", 1, "gone1.test has no SPF record")]
    [InlineData("v=spf1 ip4:192.0.2.1 include:no-policy.test -all", 0, "no-policy.test has no SPF record")]
    [InlineData("v=spf1 include:partner.test -all", 1, null)]
    public async Task AnIncludeWithoutAPolicyBreaksTheRecord(string record, int voidLookups, string? problem) {
        using var health = CreateHealthCheck();

        await health.CheckSPF(record);

        Assert.Equal(voidLookups, health.SpfAnalysis.VoidLookups.Count);
        Assert.Equal(problem != null, health.SpfAnalysis.PermError);
        Assert.Contains(problem ?? string.Empty, health.SpfAnalysis.Advisory);
    }

    [Fact]
    public async Task EveryMentionOfAPolicyUsesTheSameAnswer() {
        using var health = new DomainHealthCheck();
        int answers = 0;
        health.DnsConfiguration.QueryDnsOverride = (name, type) => name == "changing.test" && type == DnsRecordType.TXT && ++answers == 1
            ? Answer(type, "v=spf1 a:gone1.test a:gone2.test -all") : Task.FromResult(Array.Empty<DnsAnswer>());

        await health.CheckSPF("v=spf1 include:changing.test include:changing.test -all");

        Assert.Equal(4, health.SpfAnalysis.VoidLookups.Count);
    }

    [Theory]
    [InlineData("v=spf1 a:gone1.test a:gone2.test ip4:192.0.2.1 -all", "pass", false)]
    [InlineData("v=spf1 a:gone1.test a:gone2.test mx:gone3.test ip4:192.0.2.1 -all", "permerror", true)]
    public async Task ReceiversStopAfterTwoLookupsThatFindNothing(string record, string verdict, bool exceeded) {
        using var health = CreateHealthCheck();
        await health.CheckSPF(record);

        var evaluation = await health.SpfAnalysis.EvaluateHostAsync("sender.test", IPAddress.Parse("192.0.2.1"), "user@sender.test", "mail.sender.test");

        Assert.Equal(verdict, evaluation.Verdict);
        Assert.Equal(exceeded, evaluation.VoidLookupsExceeded);
    }

    [Fact]
    public async Task CancellingTheCheckStopsTheLookups() {
        using var cancellation = new CancellationTokenSource();
        using var health = new DomainHealthCheck();
        health.DnsConfiguration.QueryDnsOverride = (_, _) => {
            cancellation.Cancel();
            throw new OperationCanceledException(cancellation.Token);
        };

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => health.CheckSPF("v=spf1 a:slow.test -all", cancellation.Token));
    }

    [Fact]
    public async Task CancellingDoesNotWaitForAPendingLookup() {
        using var cancellation = new CancellationTokenSource();
        var analysis = new SpfAnalysis {
            QueryDnsOverride = (_, _) => {
                cancellation.Cancel();
                return new TaskCompletionSource<DnsAnswer[]>().Task;
            }
        };
        var record = new[] { new DnsAnswer { Type = DnsRecordType.TXT, DataRaw = "v=spf1 a:slow.test -all" } };

        var check = analysis.AnalyzeSpfRecords(record, new InternalLogger(), cancellation.Token);

        Assert.Same(check, await Task.WhenAny(check, Task.Delay(TimeSpan.FromSeconds(30))));
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => check);
    }

    private static DomainHealthCheck CreateHealthCheck() {
        var health = new DomainHealthCheck();
        health.DnsConfiguration.QueryDnsOverride = (name, type) => (name, type) switch {
            ("live.test", DnsRecordType.A) => Answer(type, "192.0.2.80"),
            ("ipv6.test", DnsRecordType.AAAA) => Answer(type, "2001:db8::80"),
            ("both.test", DnsRecordType.A) => Answer(type, "192.0.2.80"),
            ("both.test", DnsRecordType.AAAA) => Answer(type, "2001:db8::80"),
            ("no-policy.test", DnsRecordType.TXT) => Answer(type, "some text"),
            ("partner.test", DnsRecordType.TXT) => Answer(type, "v=spf1 a:gone4.test -all"),
            ("everyone.test", DnsRecordType.TXT) => Answer(type, "v=spf1 +all"),
            ("almost-everyone.test", DnsRecordType.TXT) => Answer(type, "v=spf1 -ip4:192.0.2.1 -ip6:2001:db8::1 +all"),
            ("mixed.test", DnsRecordType.TXT) => Answer(type, "v=spf1 -ip4:192.0.2.1 -ip6:2001:db8::1 a:gone1.test a:gone2.test +all"),
            ("harmless.test", DnsRecordType.TXT) => Answer(type, "v=spf1 -include:nobody.test +all"),
            ("nobody.test", DnsRecordType.TXT) => Answer(type, "v=spf1 -all"),
            ("alias.test", _) => Task.FromResult(new[] { new DnsAnswer { Type = DnsRecordType.CNAME, DataRaw = "other.test." } }),
            ("broken.test", _) => throw new TimeoutException(),
            _ => Task.FromResult(Array.Empty<DnsAnswer>())
        };
        return health;
    }

    private static Task<DnsAnswer[]> Answer(DnsRecordType type, string data) => Task.FromResult(new[] { new DnsAnswer { Type = type, DataRaw = data } });
}
