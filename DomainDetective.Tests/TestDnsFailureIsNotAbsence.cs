using System.Net;
using System.Net.Http;
using DnsClientX;
using DomainDetective.DesiredState;
using DomainDetective.Views;

namespace DomainDetective.Tests;

public class TestDnsFailureIsNotAbsence {
    private static readonly HealthCheckType[] _recordChecks = {
        HealthCheckType.MX, HealthCheckType.MTASTS, HealthCheckType.BIMI, HealthCheckType.TLSRPT, HealthCheckType.SOA,
        HealthCheckType.DKIM, HealthCheckType.CONTACT, HealthCheckType.ZONETRANSFER, HealthCheckType.OPENRESOLVER
    };

    [Theory]
    [InlineData(DnsResponseCode.ServerFailure, true)]
    [InlineData(DnsResponseCode.Refused, true)]
    [InlineData(DnsResponseCode.NXDomain, false)]
    public async Task OnlyAConclusiveAnswerCompletesARecordCheck(DnsResponseCode status, bool expectFailure) {
        using var health = new DomainHealthCheck();
        health.DnsConfiguration.QueryDnsResponseOverride = (_, _, _) => Task.FromResult(new DnsResponse {
            Status = status, Answers = Array.Empty<DnsAnswer>()
        });

        Task Run() => health.Verify("fixture.example", _recordChecks);
        if (expectFailure) {
            await Assert.ThrowsAsync<DnsQueryFailureException>(Run);
        } else {
            await Run();
        }

        var failed = health.GetAllAssessments()
            .Where(assessment => assessment.Code == "Verification.Check.Failed")
            .Select(assessment => assessment.Category).Distinct().OrderBy(name => name, StringComparer.Ordinal);
        var expected = expectFailure
            ? _recordChecks.Select(check => check.ToString()).OrderBy(name => name, StringComparer.Ordinal)
            : Enumerable.Empty<string>();
        Assert.Equal(expected, failed);
        Assert.Equal(expectFailure, health.GetAllAssessments().All(assessment => assessment.Code != "MTASTS.Record.Missing"));
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task OneFailedDkimSelectorKeepsTheOtherResults(bool autoDetect) {
        using var health = new DomainHealthCheck();
        health.DnsConfiguration.QueryDnsResponseOverride = (name, _, _) => Task.FromResult(name switch {
            "selector1._domainkey.fixture.example" => new DnsResponse {
                Status = DnsResponseCode.NoError,
                Answers = new[] { new DnsAnswer { Name = name, Type = DnsRecordType.TXT, DataRaw = "v=DKIM1; k=rsa; p=" } }
            },
            _ => new DnsResponse { Status = DnsResponseCode.ServerFailure, Answers = Array.Empty<DnsAnswer>() }
        });

        await health.VerifyDKIM("fixture.example", autoDetect ? Array.Empty<string>() : new[] { "selector1", "selector2" });

        Assert.Equal("selector1", Assert.Single(health.DKIMAnalysis.AnalysisResults).Key);
    }

    [Fact]
    public async Task OverviewShowsAFailedLookupAsFailedAndClearsItOnRetry() {
        using var health = new DomainHealthCheck();
        var status = DnsResponseCode.ServerFailure;
        health.DnsConfiguration.QueryDnsResponseOverride = (_, _, _) => Task.FromResult(new DnsResponse {
            Status = status, Error = status == DnsResponseCode.ServerFailure ? "request timed out" : string.Empty, Answers = Array.Empty<DnsAnswer>()
        });

        await Assert.ThrowsAsync<DnsQueryFailureException>(() => health.VerifyMX("fixture.example"));
        var failed = Converters.ConvertDomainOverview(health, "fixture.example");
        status = DnsResponseCode.NXDomain;
        await health.VerifyMX("fixture.example");
        var missing = Converters.ConvertDomainOverview(health, "fixture.example");

        Assert.Equal("Query failed", failed.MailDnsChecks.Single(check => check.Key == "mx").Value);
        Assert.Null(failed.Mx);
        Assert.Equal("Missing", missing.MailDnsChecks.Single(check => check.Key == "mx").Value);
        Assert.NotNull(missing.Mx);
    }

    [Theory]
    [InlineData("_mta-sts.fixture.example", DnsRecordType.TXT, false)]
    [InlineData("fixture.example", DnsRecordType.MX, true)]
    public async Task ClassificationStopsOnlyWhenADecisiveLookupFails(string failingName, DnsRecordType failingType, bool expectFailure) {
        using var health = new DomainHealthCheck();
        health.DnsConfiguration.QueryDnsResponseOverride = (name, type, _) => Task.FromResult(new DnsResponse {
            Status = name == failingName && type == failingType
                ? DnsResponseCode.ServerFailure : DnsResponseCode.NXDomain,
            Answers = Array.Empty<DnsAnswer>()
        });

        health.HttpClientFactory = new StubHttpClientFactory(_ => new HttpResponseMessage(HttpStatusCode.NotFound));

        Task Classify() => health.CollectMailClassificationSignalsAsync("fixture.example", CancellationToken.None);
        if (expectFailure) {
            await Assert.ThrowsAsync<DnsQueryFailureException>(Classify);
        } else {
            await Classify();
        }
    }

    [Theory]
    [InlineData(HealthCheckType.DKIM)]
    [InlineData(HealthCheckType.MTASTS)]
    public async Task DirectFailureIsRetainedOnceAndSurvivesFiltering(HealthCheckType check) {
        using var health = new DomainHealthCheck();
        health.DnsConfiguration.QueryDnsResponseOverride = (_, _, _) => Task.FromResult(new DnsResponse {
            Status = DnsResponseCode.ServerFailure, Answers = Array.Empty<DnsAnswer>()
        });

        await Assert.ThrowsAsync<DnsQueryFailureException>(() => check == HealthCheckType.DKIM
            ? health.VerifyDKIM("fixture.example", Array.Empty<string>()) : health.VerifyMTASTSBootstrap("fixture.example"));

        Assert.Equal(check.ToString(), Assert.Single(health.Assessments).Category);
        Assert.Equal(check.ToString(), Assert.Single(health.FilterAnalyses(new[] { check }).Assessments).Category);
        Assert.Empty(health.FilterAnalyses(new[] { HealthCheckType.CAA }).Assessments);
    }

    [Theory]
    [InlineData("fixture.example", "Query failed")]
    [InlineData("other.example", "Missing")]
    public async Task FailedDirectCheckReplacesTheResultOfTheSameDomainOnly(string retried, string expected) {
        using var health = new DomainHealthCheck();
        health.ExecutionOptions.EnableSharedMxCache = false;
        var status = DnsResponseCode.NXDomain;
        health.DnsConfiguration.QueryDnsResponseOverride = (_, _, _) => Task.FromResult(new DnsResponse {
            Status = status, Answers = Array.Empty<DnsAnswer>()
        });
        await health.Verify("fixture.example", new[] { HealthCheckType.MX });

        status = DnsResponseCode.ServerFailure;
        await Assert.ThrowsAsync<DnsQueryFailureException>(() => health.VerifyMX(retried));

        var overview = Converters.ConvertDomainOverview(health, "fixture.example");
        Assert.Equal(expected, overview.MailDnsChecks.Single(item => item.Key == "mx").Value);
    }

    [Fact]
    public async Task DesiredStateDoesNotReuseAnAnswerFromBeforeAFailedDirectCheck() {
        using var health = new DomainHealthCheck();
        health.ExecutionOptions.EnableSharedMxCache = false;
        var status = DnsResponseCode.NoError;
        health.DnsConfiguration.QueryDnsResponseOverride = (name, type, _) => Task.FromResult(new DnsResponse {
            Status = status,
            Answers = status == DnsResponseCode.NoError && type == DnsRecordType.MX
                ? new[] { new DnsAnswer { Name = name, Type = type, DataRaw = "10 mail.fixture.example" } } : Array.Empty<DnsAnswer>()
        });
        var profile = new DesiredStateProfile { Mx = new DesiredStateMxPolicy { RequireRecord = true } };
        bool QueryFailed() => DesiredStateEvaluator.Evaluate("fixture.example", health, profile)
            .Assessments.Any(value => value.Code == "DesiredState.Check.QueryFailed");

        await health.VerifyMX("fixture.example");
        Assert.False(QueryFailed());
        status = DnsResponseCode.ServerFailure;
        await Assert.ThrowsAsync<DnsQueryFailureException>(() => health.VerifyMX("fixture.example"));
        Assert.True(QueryFailed());
        status = DnsResponseCode.NoError;
        await health.VerifyMX("fixture.example");
        Assert.False(QueryFailed());
    }

    [Fact]
    public async Task CancelledRetryKeepsTheEarlierFailure() {
        using var health = new DomainHealthCheck();
        health.DnsConfiguration.QueryDnsResponseOverride = (_, _, _) => Task.FromResult(new DnsResponse {
            Status = DnsResponseCode.ServerFailure, Answers = Array.Empty<DnsAnswer>()
        });
        await Assert.ThrowsAsync<DnsQueryFailureException>(() => health.VerifyMTASTSBootstrap("fixture.example"));

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
            health.VerifyMTASTSBootstrap("fixture.example", new CancellationToken(true)));

        Assert.Single(health.Assessments, value => value.Code == "Verification.Check.Failed");
    }

    [Fact]
    public async Task SharedDirectCheckRetainsItsFailure() {
        using var health = new DomainHealthCheck();
        var answer = new TaskCompletionSource<DnsResponse>(TaskCreationOptions.RunContinuationsAsynchronously);
        health.DnsConfiguration.QueryDnsResponseOverride = (_, _, _) => answer.Task;

        var first = health.VerifySMTPTLS("fixture.example");
        Assert.Same(first, health.VerifySMTPTLS("fixture.example"));
        answer.SetResult(new DnsResponse { Status = DnsResponseCode.ServerFailure, Answers = Array.Empty<DnsAnswer>() });
        await Assert.ThrowsAsync<DnsQueryFailureException>(() => first);

        Assert.Equal("SMTPTLS", Assert.Single(health.Assessments).Category);
    }

    [Fact]
    public async Task LateDirectFailureDoesNotReplaceANewerRun() {
        using var health = new DomainHealthCheck();
        health.ExecutionOptions.EnableSharedMxCache = false;
        var started = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        var release = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        health.DnsConfiguration.QueryDnsResponseOverride = async (name, _, _) => {
            var late = name == "late.example";
            if (late) {
                started.TrySetResult(true);
                await release.Task;
            }
            return new DnsResponse { Status = late ? DnsResponseCode.ServerFailure : DnsResponseCode.NXDomain, Answers = Array.Empty<DnsAnswer>() };
        };

        var direct = health.VerifyMX("late.example");
        await started.Task;
        await health.Verify("fixture.example", new[] { HealthCheckType.MX });
        release.SetResult(true);
        await Assert.ThrowsAsync<DnsQueryFailureException>(() => direct);

        Assert.DoesNotContain(health.Assessments, value => value.Code == "Verification.Check.Failed");
    }

    [Fact]
    public async Task SmimeaLookupFailureIsReported() {
        using var health = new DomainHealthCheck();
        health.DnsConfiguration.QueryDnsResponseOverride = (_, _, _) => Task.FromResult(new DnsResponse {
            Status = DnsResponseCode.ServerFailure, Answers = Array.Empty<DnsAnswer>()
        });
        await Assert.ThrowsAsync<DnsQueryFailureException>(() => health.VerifySMIMEA("user@fixture.example"));
        Assert.IsType<CheckFailureInfo>(Assert.Single(Converters.ConvertChecks(health, new[] { HealthCheckType.SMIMEA })));
    }
}
