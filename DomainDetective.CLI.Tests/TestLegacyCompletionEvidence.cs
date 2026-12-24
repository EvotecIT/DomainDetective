using DnsClientX;
using Xunit.Abstractions;

namespace DomainDetective.CLI.Tests;

[Collection("HttpListener")]
public class TestLegacyCompletionEvidence {
    private readonly ITestOutputHelper _output;
    public TestLegacyCompletionEvidence(ITestOutputHelper output) => _output = output;

    [Fact]
    public async Task SelectedSummaryIncludesCompletedChecksOutsideTheLegacyMap() {
        using var health = new DomainHealthCheck();
        health.DnsConfiguration.QueryDnsResponseOverride = (_, _, _) => Task.FromResult(new DnsResponse { Status = DnsResponseCode.NoError });
        await health.Verify("fixture.example", new[] { HealthCheckType.SOA });
        using var output = new ConsoleCapture();
        OutputFormatters.FormatAsSelectedSummary(health, new[] { HealthCheckType.SOA }, health.VerificationCompletedChecks.ToHashSet());
        _output.WriteLine(output.Results);
        Assert.Contains("SOA", output.Results);
        Assert.DoesNotContain("SPF", output.Results);
    }

    [Fact]
    public async Task BatchCliRetainsTheRequestedSupplementalLookup() {
        int cnameQueries = 0;
        using var health = new DomainHealthCheck();
        health.ExecutionOptions.IncludeTakeoverCname = true;
        health.DnsConfiguration.QueryDnsResponseOverride = (_, type, _) => {
            if (type == DnsRecordType.CNAME) { Interlocked.Increment(ref cnameQueries); }
            return Task.FromResult(new DnsResponse { Status = DnsResponseCode.NoError });
        };
        var runs = await CommandUtilities.RunDomainBatchAsync(new[] { "fixture.example" }, new[] { HealthCheckType.CAA }, null, null,
            _ => health, false, true, CancellationToken.None);
        Assert.Null(Assert.Single(runs).Error);
        Assert.Equal(1, cnameQueries);
        Assert.True(health.VerificationTakeoverCompleted);
    }

    [Fact]
    public async Task SelectedReportDoesNotAssessUnrequestedChecks() {
        using var health = new DomainHealthCheck();
        health.DnsConfiguration.QueryDnsResponseOverride = (_, _, _) => Task.FromResult(new DnsResponse { Status = DnsResponseCode.NoError });
        await health.Verify("fixture.example", new[] { HealthCheckType.CAA });
        using var output = new ConsoleCapture();
        SecurityReportView.Write(new[] { health });
        _output.WriteLine(output.Results);
        Assert.Contains("CAA", output.Results);
        Assert.DoesNotContain("SPF", output.Results);
        Assert.DoesNotContain("THREAT", output.Results);
        Assert.Empty(health.BuildSummary().Hints);
        Assert.Equal(new[] { HealthCheckType.CAA }, health.BuildSummary().AssessedChecks);
    }

    [Fact]
    public async Task RequestedTakeoverFailureRetainsPrimaryEvidenceAndMarksOutputIncomplete() {
        using var health = new DomainHealthCheck();
        health.DnsConfiguration.QueryDnsResponseOverride = (_, type, _) => {
            if (type == DnsRecordType.CNAME) { throw new InvalidOperationException("Synthetic takeover lookup failure"); }
            return Task.FromResult(new DnsResponse { Status = DnsResponseCode.NoError,
                Answers = type == DnsRecordType.TXT
                    ? new[] { new DnsAnswer { Type = type, DataRaw = "v=spf1 -all" } } : Array.Empty<DnsAnswer>() });
        };
        health.ExecutionOptions.IncludePlainHttp = true;
        health.PlainHttpAnalysis.HttpHandlerFactory = () => new SuccessfulHttpHandler();
        health.ExecutionOptions.IncludeTakeoverCname = true;
        await Assert.ThrowsAsync<InvalidOperationException>(() => health.Verify("fixture.example", new[] { HealthCheckType.SPF }));
        Assert.False(health.VerificationTakeoverCompleted);
        Assert.True(health.VerificationPlainHttpCompleted);
        Assert.Contains(HealthCheckType.SPF, health.VerificationCompletedChecks);
        using var json = System.Text.Json.JsonDocument.Parse(health.ToJson());
        Assert.False(json.RootElement.GetProperty("VerificationCompleted").GetBoolean());
        Assert.Contains("v=spf1 -all", health.ToJson());
        using var output = new ConsoleCapture();
        var runs = new[] { new DomainHealthCheckRun("fixture.example", health, null) };
        CommandUtilities.WriteBatchResults(runs, new[] { HealthCheckType.SPF }, true, false, true, false, false, false, false);
        _output.WriteLine(output.Results + output.Messages);
        Assert.Contains("http://fixture.example", output.Results);
        Assert.Contains("200", output.Results);
        Assert.Contains("Takeover risk", output.Results + output.Messages);
        Assert.Contains("Incomplete", output.Messages);
    }

    private sealed class SuccessfulHttpHandler : System.Net.Http.HttpMessageHandler {
        protected override Task<System.Net.Http.HttpResponseMessage> SendAsync(System.Net.Http.HttpRequestMessage request, CancellationToken token) =>
            Task.FromResult(new System.Net.Http.HttpResponseMessage(System.Net.HttpStatusCode.OK));
    }
}
