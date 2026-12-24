using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using DnsClientX;
using DomainDetective.Reports;
using DomainDetective.Views;
using Xunit;

namespace DomainDetective.Tests;

public class TestUnexpectedCertificates {
    private const string LetsEncrypt = "C=US, O=Let's Encrypt, CN=R11";
    private const string GoDaddy = "C=US, O=GoDaddy.com, Inc., CN=Go Daddy Secure Certificate Authority - G2";
    private const string DigiCert = "C=US, O=DigiCert Inc, CN=DigiCert TLS RSA SHA256 2020 CA1";

    [Fact]
    public async Task IssuersOutsideTheCaaPolicyAreListedNewestFirst() {
        var analysis = await AnalyzeAsync(new Dictionary<string, string[]> { ["example.com"] = new[] { "0 issue \"letsencrypt.org\"" } },
            Row(1, LetsEncrypt, "www.example.com", 5),
            Row(2, GoDaddy, "old.example.com", 60),
            Row(3, DigiCert, "shop.example.com", 3),
            Row(4, GoDaddy, "expired.example.com", 200),
            Row(5, "C=US, O=Unheard Of CA, CN=Issuing", "other.example.com", 2));

        Assert.Equal(new[] { "shop.example.com", "old.example.com" }, analysis.UnexpectedCertificates.Select(static certificate => certificate.Name));
        UnexpectedCertificate newest = analysis.UnexpectedCertificates[0];
        Assert.Equal(("DigiCert", "example.com", "0003"), (newest.Issuer, newest.PolicyName, newest.SerialNumber));
        Assert.Equal(new[] { "letsencrypt.org" }, newest.Allowed);

        CheckAssessment check = Assert.Single(Assert.Single(DomainAssessmentBuilder.Build(new object[] { Converters.Convert(analysis) }).Domains).Checks);
        Assert.Equal(CheckOutcome.Warning, check.Outcome);
        Assert.Equal("Unexpected certificates", AssessmentReportWording.DoFirstTitle(check));
    }

    [Fact]
    public async Task AnOlderCertificateIsOnlyWorthChecking() {
        var analysis = await AnalyzeAsync(new Dictionary<string, string[]> { ["example.com"] = new[] { "0 issue \"letsencrypt.org\"" } }, Row(1, GoDaddy, "example.com", 60));
        Assert.Equal(AssessmentSeverity.Info, Finding(analysis).Severity);
    }

    [Fact]
    public async Task APolicyBelowTheDomainAppliesToItsNames() {
        var analysis = await AnalyzeAsync(new Dictionary<string, string[]> {
            ["example.com"] = new[] { "0 issue \"letsencrypt.org\"", "0 issuewild \";\"" },
            ["shop.example.com"] = new[] { "0 issue \"digicert.com; account=1\"" }
        }, Row(1, DigiCert, "eu.shop.example.com", 3), Row(2, LetsEncrypt, "*.example.com", 3), Row(3, DigiCert, "*.shop.example.com", 3));

        UnexpectedCertificate wildcard = Assert.Single(analysis.UnexpectedCertificates);
        Assert.Equal("*.example.com", wildcard.Name);
        Assert.Empty(wildcard.Allowed);
    }

    [Fact]
    public async Task AStricterPolicyBelowTheDomainAppliesToEveryName() {
        string names = string.Join("\\n", Enumerable.Range(1, 12).Select(static i => $"n{i}.example.com"));
        var analysis = Create(Row(1, DigiCert, "n1.example.com", 3).Replace("\"name_value\": \"n1.example.com\"", $"\"name_value\": \"{names}\""));
        analysis.CaaLookup = (name, _) => Task.FromResult(name switch {
            "example.com" => Records(name, "0 issue \"digicert.com\""),
            "n12.example.com" => Records(name, "0 issue \"letsencrypt.org\""),
            _ => Array.Empty<DnsAnswer>()
        });
        await analysis.AnalyzeAsync("EXAMPLE.com");
        Assert.Equal(("n12.example.com", "n12.example.com"), Assert.Single(analysis.UnexpectedCertificates.Select(static certificate => (certificate.Name, certificate.PolicyName))));
    }

    [Fact]
    public async Task CertificatesBeyondTheLookupLimitAreReportedAsNotCompared() {
        var analysis = await AnalyzeAsync(new Dictionary<string, string[]>(), Enumerable.Range(1, 205).Select(static i => Row(i, DigiCert, $"n{i}.example.com", 3)).ToArray());
        Assert.Contains("200 names", analysis.CaaComparisonFailureReason);
    }

    [Theory]
    [InlineData("0 iodef \"mailto:security@example.com\"")]
    [InlineData(null)]
    public async Task WithoutARestrictionNothingIsUnexpected(string? record) {
        var policy = record == null ? new Dictionary<string, string[]>() : new Dictionary<string, string[]> { ["example.com"] = new[] { record } };
        var analysis = await AnalyzeAsync(policy, Row(1, GoDaddy, "example.com", 3));
        Assert.Empty(analysis.UnexpectedCertificates);
        Assert.Null(analysis.CaaComparisonFailureReason);
    }

    [Fact]
    public async Task APolicyThatCannotBeReadIsReportedAsNotCompared() {
        var analysis = await AnalyzeAsync(new Dictionary<string, string[]> { ["example.com"] = new[] { "0 issue \"digicert.com\"", "0 issue \"not a name\"" } }, Row(1, GoDaddy, "example.com", 3));
        Assert.Empty(analysis.UnexpectedCertificates);
        Assert.Equal("a CAA record of example.com cannot be read.", analysis.CaaComparisonFailureReason);
    }

    [Fact]
    public async Task OldAndRecentCertificatesAreReportedApartUnderTheNameThatHasThePolicy() {
        var analysis = Create(Row(1, GoDaddy, "example.com", 3), Row(2, DigiCert, "example.com", 60));
        analysis.CaaLookup = static (_, _) => Task.FromResult(Records("policy.example.net", "0 issue \"letsencrypt.org\""));
        await analysis.AnalyzeAsync("example.com");
        Assert.Equal(new[] { AssessmentSeverity.Warning, AssessmentSeverity.Info }, analysis.Assessments.Where(static item => item.Code == CtTimelineCodes.UnexpectedIssuer).Select(static item => item.Severity));
        Assert.All(analysis.UnexpectedCertificates, static certificate => Assert.Equal("policy.example.net", certificate.PolicyName));
    }

    [Fact]
    public async Task AFailedLookupIsReportedAndNotReadAsAViolation() {
        var analysis = Create(Row(1, GoDaddy, "example.com", 3));
        analysis.CaaLookup = (_, _) => throw new InvalidOperationException("The server did not answer.");
        await analysis.AnalyzeAsync("example.com");
        Assert.Empty(analysis.UnexpectedCertificates);
        Assert.Equal("The server did not answer.", analysis.CaaComparisonFailureReason);
    }

    [Fact]
    public async Task ExpectedIssuersReplaceTheCaaPolicy() {
        var analysis = Create(Row(1, LetsEncrypt, "www.example.com", 60), Row(2, DigiCert, "shop.example.com", 60), Row(3, GoDaddy, "old.example.com", 60));
        analysis.ExpectedIssuers.AddRange(new[] { "let's encrypt", "digicert.com" });
        analysis.CaaLookup = static (name, _) => Task.FromResult(Records(name, "0 issue \"letsencrypt.org\""));
        await analysis.AnalyzeAsync("example.com");
        UnexpectedCertificate certificate = Assert.Single(analysis.UnexpectedCertificates);
        Assert.Equal((UnexpectedCertificateReason.IssuerNotExpected, "GoDaddy"), (certificate.Reason, certificate.Issuer));
        Assert.Equal(AssessmentSeverity.Warning, Finding(analysis).Severity);
    }

    [Fact]
    public async Task TheHealthCheckLooksUpThePolicy() {
        var health = new DomainHealthCheck();
        health.DnsConfiguration.QueryDnsOverride = (name, type) => Task.FromResult(name == "example.com" && type == DnsRecordType.CAA ? Records(name, "0 issue \"letsencrypt.org\"") : Array.Empty<DnsAnswer>());
        health.CtTimelineAnalysis.CrtShExactUrlTemplate = string.Empty;
        health.CtTimelineAnalysis.QueryOverride = (_, _) => Task.FromResult("[" + Row(1, GoDaddy, "www.example.com", 3) + "]");
        await health.VerifyCtTimelineAsync("example.com");
        Assert.Equal("www.example.com", Assert.Single(health.CtTimelineAnalysis.UnexpectedCertificates).Name);
    }

    private static Assessment Finding(CertificateTransparencyTimelineAnalysis analysis) => Assert.Single(analysis.Assessments, static assessment => assessment.Code == "CTTL.UnexpectedIssuer");

    private static async Task<CertificateTransparencyTimelineAnalysis> AnalyzeAsync(Dictionary<string, string[]> policies, params string[] rows) {
        CertificateTransparencyTimelineAnalysis analysis = Create(rows);
        analysis.CaaLookup = (name, _) => Task.FromResult(policies.TryGetValue(name, out string[]? records) ? Records(name, records) : Array.Empty<DnsAnswer>());
        await analysis.AnalyzeAsync("example.com", new InternalLogger(), CancellationToken.None);
        return analysis;
    }

    private static CertificateTransparencyTimelineAnalysis Create(params string[] rows) => new() {
        CrtShExactUrlTemplate = string.Empty, QueryOverride = (_, _) => Task.FromResult("[" + string.Join(",", rows) + "]")
    };

    private static DnsAnswer[] Records(string name, params string[] records) =>
        records.Select(record => new DnsAnswer { Name = name, Type = DnsRecordType.CAA, DataRaw = record }).ToArray();

    private static string Row(int id, string issuer, string name, int daysAgo) {
        string At(int days) => DateTimeOffset.UtcNow.AddDays(days).ToString("O", CultureInfo.InvariantCulture);
        return $@"{{ ""id"": {id}, ""issuer_name"": ""{issuer}"", ""entry_timestamp"": ""{At(-daysAgo)}"", ""not_before"": ""{At(-daysAgo)}"", ""not_after"": ""{At(90 - daysAgo)}"", ""common_name"": ""{name}"", ""name_value"": ""{name}"", ""serial_number"": ""{id:X4}"" }}";
    }
}
