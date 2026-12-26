using System.Text.Json;
using DomainDetective.Helpers;
using DnsClientX;

namespace DomainDetective.Tests;

public sealed class TestDnsResolverAssessment {
    private const string Cloudflare = "udp@1.1.1.1:53";
    private const string Quad9 = "udp@9.9.9.9:53";

    [Fact]
    public async Task AnalyzeAsync_OneResolverBlocksTheName_ReportsOneErrorForThatResolverAcrossRecordTypes() {
        var analysis = Analysis((endpoint, name, type) => endpoint.Host == "9.9.9.9"
            ? Reply(DnsResponseCode.NoError, ede: 17)
            : Reply(DnsResponseCode.NoError, Answer(name, type)));

        await analysis.AnalyzeAsync("example.com");

        Assessment finding = Assert.Single(analysis.Assessments);
        Assert.Equal(AssessmentSeverity.Error, finding.Severity);
        Assert.Equal(DnsResolverCodes.PolicyBlocked, finding.Code);
        Assert.Equal("Quad9 (9.9.9.9): Blocks the name (EDE 17 Filtered) (A, AAAA)", finding.Message);
        Assert.Equal(Quad9, finding.Target);
        Assert.Equal(2, analysis.ExpectedReplies);
        Assert.All(analysis.Replies.Where(static reply => reply.Endpoint == Quad9), static reply => Assert.True(reply.IsBlocked));
    }

    [Fact]
    public async Task AnalyzeAsync_EveryResolverAnswers_RecordsOnePositiveFinding() {
        var analysis = Analysis((_, name, type) => Reply(DnsResponseCode.NoError, Answer(name, type)));

        await analysis.AnalyzeAsync("example.com");

        Assessment finding = Assert.Single(analysis.Assessments);
        Assert.Equal(AssessmentSeverity.Info, finding.Severity);
        Assert.Equal("All 2 resolvers answered A and AAAA as expected.", finding.Message);
        Assert.Equal(new[] { "Cloudflare (1.1.1.1)", "Cloudflare (1.1.1.1)", "Quad9 (9.9.9.9)", "Quad9 (9.9.9.9)" },
            analysis.Replies.Select(static reply => reply.Resolver));
    }

    [Theory]
    [InlineData(true, DnsResponseCode.NXDomain, "DNSRESOLVERS.Name.Missing", AssessmentSeverity.Error)]
    [InlineData(false, DnsResponseCode.NoError, "DNSRESOLVERS.Name.StillResolves", AssessmentSeverity.Warning)]
    [InlineData(false, DnsResponseCode.NXDomain, "DNSRESOLVERS.Answers.Expected", AssessmentSeverity.Info)]
    public async Task AnalyzeAsync_ExpectedPresence_JudgesNameReplies(bool expectExists, DnsResponseCode status, string code, AssessmentSeverity severity) {
        var analysis = Analysis((_, _, _) => Reply(status));
        analysis.ExpectNameExists = expectExists;

        await analysis.AnalyzeAsync("retired.example");

        Assert.All(analysis.Assessments, finding => {
            Assert.Equal(code, finding.Code);
            Assert.Equal(severity, finding.Severity);
        });
        Assert.NotEmpty(analysis.Assessments);
    }

    [Fact]
    public async Task AnalyzeAsync_ServerFailureWithDnssecError_ReportsDnssecFailureRatherThanAGenericFailure() {
        var analysis = Analysis((_, _, _) => Reply(DnsResponseCode.ServerFailure, ede: 6));
        analysis.Resolvers = new[] { Cloudflare };
        analysis.RecordTypes = new[] { DnsRecordType.A };

        await analysis.AnalyzeAsync("example.com");

        Assessment finding = Assert.Single(analysis.Assessments);
        Assert.Equal(DnsResolverCodes.DnssecFailed, finding.Code);
        Assert.Equal("Cloudflare (1.1.1.1): DNSSEC validation failed (EDE 6 DNSSEC Bogus) (A)", finding.Message);
    }

    [Fact]
    public async Task AnalyzeAsync_NoReplyFromUnknownResolver_WarnsWithTheResolverAddress() {
        var analysis = Analysis((_, _, _) => new ResolverQueryAttemptResult {
            Response = new DnsResponse { Error = "Connection refused" }
        });
        analysis.Resolvers = new[] { "udp@192.0.2.53:53" };
        analysis.RecordTypes = new[] { DnsRecordType.A };

        await analysis.AnalyzeAsync("example.com");

        Assessment finding = Assert.Single(analysis.Assessments);
        Assert.Equal(AssessmentSeverity.Warning, finding.Severity);
        Assert.Equal("192.0.2.53: No reply (A)", finding.Message);
        Assert.False(Assert.Single(analysis.Replies).Received);
    }

    [Fact]
    public async Task AnalyzeAsync_AuthenticDataRequiredButMissing_WarnsWithoutFailingTheName() {
        var analysis = Analysis((endpoint, name, type) => Reply(DnsResponseCode.NoError, Answer(name, type), authenticData: endpoint.Host == "1.1.1.1"));
        analysis.RequireAuthenticData = true;
        analysis.RecordTypes = new[] { DnsRecordType.A };

        await analysis.AnalyzeAsync("example.com");

        Assessment finding = Assert.Single(analysis.Assessments);
        Assert.Equal(DnsResolverCodes.DnssecNotAuthenticated, finding.Code);
        Assert.Equal("Quad9 (9.9.9.9): The resolver did not set AD (A)", finding.Message);
    }

    [Fact]
    public async Task AnalyzeAsync_DohEndpointWithPathAndQuery_KeepsOnlyTheSchemeAndHost() {
        var analysis = Analysis((_, _, _) => Reply(DnsResponseCode.ServerFailure));
        analysis.Resolvers = new[] { "https://resolver.example/private-policy?token=sample-only" };
        analysis.RecordTypes = new[] { DnsRecordType.A };

        await analysis.AnalyzeAsync("example.com");

        Assessment finding = Assert.Single(analysis.Assessments);
        Assert.Equal("https://resolver.example", finding.Target);
        Assert.Equal("resolver.example: Returned ServerFailure (A)", finding.Message);
        Assert.Equal("https://resolver.example", Assert.Single(analysis.Replies).Endpoint);

        Assert.DoesNotContain("sample-only", JsonSerializer.Serialize(analysis, JsonOptions.Default));
        Assert.DoesNotContain("sample-only", JsonSerializer.Serialize(DomainPortfolioSnapshotBuilder.ExtractFacts(analysis).ToList()));
    }

    [Fact]
    public async Task FilterAnalyses_SourceRunsAgain_SnapshotKeepsItsFindings() {
        var health = new DomainHealthCheck();
        health.DnsResolverAssessment.Resolvers = new[] { Quad9 };
        health.DnsResolverAssessment.RecordTypes = new[] { DnsRecordType.A };
        health.DnsResolverAssessment.QueryOverride = (_, name, type, _) => Task.FromResult(Reply(DnsResponseCode.NoError, Answer(name, type), ede: 17));
        await health.VerifyDnsResolversAsync("example.com");

        DomainHealthCheck snapshot = health.FilterAnalyses(new[] { HealthCheckType.DNSRESOLVERS });
        health.DnsResolverAssessment.QueryOverride = (_, name, type, _) => Task.FromResult(Reply(DnsResponseCode.NoError, Answer(name, type)));
        await health.VerifyDnsResolversAsync("example.com");

        Assert.Equal(DnsResolverCodes.PolicyBlocked, Assert.Single(snapshot.DnsResolverAssessment.Assessments).Code);
        Assert.Equal(DnsResolverCodes.AnswersExpected, Assert.Single(health.DnsResolverAssessment.Assessments).Code);
    }

    [Fact]
    public async Task VerifyDnsResolversAsync_PublicSuffixAfterDomain_ClearsThePreviousResults() {
        var health = new DomainHealthCheck();
        health.DnsResolverAssessment.Resolvers = new[] { Quad9 };
        health.DnsResolverAssessment.QueryOverride = (_, _, _, _) => Task.FromResult(Reply(DnsResponseCode.NoError, ede: 17));
        await health.VerifyDnsResolversAsync("example.com");

        await health.VerifyDnsResolversAsync("com");

        Assert.Null(health.DnsResolverAssessment.Subject);
        Assert.Empty(health.DnsResolverAssessment.Assessments);
        Assert.Empty(health.DnsResolverAssessment.Replies);
        Assert.Equal(new[] { Quad9 }, health.DnsResolverAssessment.Resolvers);
    }

    private static DnsResolverAssessmentAnalysis Analysis(Func<DnsResolverEndpoint, string, DnsRecordType, ResolverQueryAttemptResult> reply) =>
        new() {
            Resolvers = new[] { Cloudflare, Quad9 },
            QueryOverride = (endpoint, name, type, _) => Task.FromResult(reply(endpoint, name, type))
        };

    private static ResolverQueryAttemptResult Reply(DnsResponseCode status, DnsAnswer? answer = null, int? ede = null, bool authenticData = false) =>
        new() {
            Response = new DnsResponse {
                Status = status,
                AuthenticData = authenticData,
                Answers = answer == null ? Array.Empty<DnsAnswer>() : new[] { answer.Value },
                ExtendedDnsErrors = ede is int code ? new[] { new ExtendedDnsError { InfoCode = code } } : Array.Empty<ExtendedDnsError>()
            }
        };

    private static DnsAnswer Answer(string name, DnsRecordType type) =>
        new() { Name = name, Type = type, DataRaw = type == DnsRecordType.AAAA ? "2001:db8::1" : "192.0.2.1" };

    [Fact]
    public void NamedProvidersBecomeResolvers() {
        var analysis = new DnsResolverAssessmentAnalysis();

        analysis.UseResolvers(DnsEndpoint.Cloudflare, DnsEndpoint.Quad9, DnsEndpoint.Quad9Http3, DnsEndpoint.ComodoSecureDns, DnsEndpoint.Quad9Quic);

        Assert.Equal(new[] { "https://1.1.1.1/dns-query", "https://dns.quad9.net/dns-query", "doh3@https://dns.quad9.net/dns-query", "udp@8.26.56.26:53", "quic@dns.quad9.net:853" }, analysis.Resolvers);
        Assert.Equal(5, EndpointParser.TryParseMany(analysis.Resolvers, out _).Select(endpoint => (endpoint.Transport, endpoint.RequestFormat, endpoint.ToString())).Distinct().Count());
    }
}
