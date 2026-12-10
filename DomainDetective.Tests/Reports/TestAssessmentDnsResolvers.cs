using DnsClientX;
using DomainDetective.Reports;

namespace DomainDetective.Tests.Reports;

public sealed class TestAssessmentDnsResolvers {
    [Fact]
    public async Task Build_BlockedResolver_FailsTheCheckAndKeepsTheReplyTable() {
        var health = new DomainHealthCheck();
        health.DnsResolverAssessment.Resolvers = new[] { "udp@1.1.1.1:53", "udp@9.9.9.9:53" };
        health.DnsResolverAssessment.RecordTypes = new[] { DnsRecordType.A };
        health.DnsResolverAssessment.QueryOverride = (endpoint, name, type, _) => Task.FromResult(new ResolverQueryAttemptResult {
            Response = endpoint.Host == "9.9.9.9"
                ? new DnsResponse { Status = DnsResponseCode.NXDomain, ExtendedDnsErrors = new[] { new ExtendedDnsError { InfoCode = 15 } } }
                : new DnsResponse { Status = DnsResponseCode.NoError, Answers = new[] { new DnsAnswer { Name = name, Type = type, DataRaw = "192.0.2.1" } } }
        });

        await health.VerifyDnsResolversAsync("example.com");
        DomainAssessmentReport report = DomainAssessmentBuilder.Build(DomainDetective.Views.Converters.ConvertChecks(health, new[] { HealthCheckType.DNSRESOLVERS }));

        CheckAssessment check = Assert.Single(report.Domains.SelectMany(static domain => domain.Checks), static check => check.Check == HealthCheckType.DNSRESOLVERS);
        Assert.Equal(CheckOutcome.Error, check.Outcome);
        Assert.Equal("Quad9 (9.9.9.9): Blocks the name (EDE 15 Blocked) (A)", Assert.Single(check.Findings).Message);
        CheckEvidence replies = Assert.Single(check.Evidence, static evidence => evidence.Title == "Resolver replies");
        Assert.True(replies.Volatile);
        Assert.Equal(new[] { "Quad9 (9.9.9.9)", "A", "NXDomain", "Blocks the name (EDE 15 Blocked)", "No", "15 Blocked", "UDP", "", "0", "" },
            replies.Rows.Single(static row => row[0].StartsWith("Quad9", StringComparison.Ordinal)));
    }
}
