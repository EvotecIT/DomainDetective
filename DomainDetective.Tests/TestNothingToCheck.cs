using System.Collections.Generic;
using System.Linq;
using System.Threading.Tasks;
using DnsClientX;
using DomainDetective.Reports;
using DomainDetective.Views;

namespace DomainDetective.Tests;

public class TestNothingToCheck {
    [Fact]
    public async Task DomainThatDoesNotExistGetsNoGrade() {
        var health = Answering(DnsResponseCode.NXDomain);
        await health.Verify("missing.example", new[] { HealthCheckType.SPF, HealthCheckType.STARTTLS, HealthCheckType.ZONETRANSFER });

        Assert.False(health.DomainExists);
        var domain = Assess(health);
        Assert.True(domain.NotFound);
        Assert.Null(domain.Score);
        Assert.All(domain.Checks, static check => Assert.False(check.Scored));
    }

    [Theory]
    [InlineData(DnsResponseCode.NoError, true)]
    [InlineData(DnsResponseCode.ServerFailure, null)]
    public async Task OnlyNxDomainSaysThatADomainDoesNotExist(DnsResponseCode status, bool? exists) {
        var health = Answering(status);
        await health.Verify("example.com", new[] { HealthCheckType.SPF });

        Assert.Equal(exists, health.DomainExists);
        Assert.False(Assess(health).NotFound);
    }

    [Fact]
    public async Task ChecksWithoutAnythingToTestDoNotCountAsPassed() {
        var health = Answering(DnsResponseCode.NoError);
        await health.Verify("example.com", new[] { HealthCheckType.STARTTLS, HealthCheckType.SMTPTLS, HealthCheckType.ZONETRANSFER, HealthCheckType.OPENRESOLVER });

        var domain = Assess(health);
        Assert.Null(domain.Score);
        Assert.All(domain.Checks, static check => { Assert.False(check.Scored); Assert.Null(check.Score); });
    }

    [Fact]
    public async Task DomainsWithoutAnythingToTestDoNotPassEveryCheck() {
        var views = new List<object>();
        foreach (var name in new[] { "example.com", "example.org" }) {
            var health = Answering(DnsResponseCode.NoError);
            await health.Verify(name, new[] { HealthCheckType.STARTTLS });
            views.AddRange(Converters.ConvertChecks(health).Cast<object>());
        }
        Assert.Equal("Both domains have no check that could be graded.", AssessmentReportWording.ReportVerdict(DomainAssessmentBuilder.Build(views)));
    }

    [Fact]
    public async Task FilteredResultsRememberThatTheDomainDoesNotExist() {
        var health = Answering(DnsResponseCode.NXDomain);
        await health.Verify("missing.example", new[] { HealthCheckType.SPF });
        using var filtered = health.FilterAnalyses(new[] { HealthCheckType.SPF });
        Assert.False(filtered.DomainExists);
    }

    [Fact]
    public async Task ALaterCheckNoticesThatTheDomainWasRegistered() {
        var status = DnsResponseCode.NXDomain;
        var health = new DomainHealthCheck();
        health.DnsConfiguration.QueryDnsResponseOverride = (_, _, _) => Task.FromResult(new DnsResponse { Status = status });
        await health.Verify("missing.example", new[] { HealthCheckType.SOA });
        await health.VerifySOA("missing.example");
        Assert.False(health.DomainExists);

        status = DnsResponseCode.NoError;
        await health.VerifySOA("other.example");
        Assert.False(health.DomainExists);
        await health.VerifySOA("missing.example");
        Assert.True(health.DomainExists);
    }

    [Fact]
    public async Task ALaterLookupFailureDoesNotHideThatTheDomainExists() {
        var registered = false;
        var health = new DomainHealthCheck();
        health.DnsConfiguration.QueryDnsResponseOverride = (_, type, _) => Task.FromResult(new DnsResponse {
            Status = !registered ? DnsResponseCode.NXDomain : type == DnsRecordType.SOA ? DnsResponseCode.NoError : DnsResponseCode.ServerFailure
        });
        await health.Verify("missing.example", new[] { HealthCheckType.SOA });
        Assert.False(health.DomainExists);

        registered = true;
        await Assert.ThrowsAsync<DnsQueryFailureException>(() => health.VerifySOA("missing.example"));
        Assert.True(health.DomainExists);
    }

    [Theory]
    [InlineData("RDAP.Expiry.Soon", AssessmentSeverity.Warning, CheckOutcome.Warning)]
    [InlineData("RDAP.Status.Hold", AssessmentSeverity.Warning, CheckOutcome.Warning)]
    [InlineData("RDAP.Expiry.Expired", AssessmentSeverity.Error, CheckOutcome.Error)]
    public void RegistrationThatRunsOutNeedsAttention(string code, AssessmentSeverity severity, CheckOutcome outcome) {
        var report = DomainAssessmentBuilder.Build(new object[] {
            new RdapInfo {
                Check = HealthCheckType.RDAP, Area = AnalysisArea.DNS, Subject = "example.com",
                Assessments = new[] { new Assessment { Code = code, Severity = severity, Message = "Registration." } }
            }
        });
        Assert.Equal(outcome, Assert.Single(Assert.Single(report.Domains).Checks).Outcome);
    }

    private static DomainHealthCheck Answering(DnsResponseCode status) {
        var health = new DomainHealthCheck();
        health.DnsConfiguration.QueryDnsResponseOverride = (_, _, _) => Task.FromResult(new DnsResponse { Status = status });
        return health;
    }

    private static DomainAssessment Assess(DomainHealthCheck health) =>
        Assert.Single(DomainAssessmentBuilder.Build(Converters.ConvertChecks(health).Cast<object>().ToList()).Domains);
}
