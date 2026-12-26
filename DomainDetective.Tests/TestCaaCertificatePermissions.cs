using System.Collections.Generic;
using System.Linq;
using System.Threading.Tasks;
using DnsClientX;

namespace DomainDetective.Tests;

public class TestCaaCertificatePermissions {
    [Theory]
    [InlineData("0 issuevmc \"digicert.com\"", "digicert.com", false)]
    [InlineData("0 issuevmc \";\"", null, true)]
    [InlineData("0 issue \"digicert.com\"", null, false)]
    public async Task VmcIssuersAreSeparateFromTlsIssuers(string record, string? issuer, bool denied) {
        using var health = new DomainHealthCheck();

        await health.CheckCAA(record);

        CAAAnalysis caa = health.CAAAnalysis;
        Assert.Equal(issuer, caa.CanIssueVmc.SingleOrDefault());
        Assert.Equal(denied, caa.VmcIssuanceDenied);
        Assert.Equal(record.Contains("issue "), caa.CanIssueCertificatesForDomain.Count > 0);
        Assert.Equal(0, caa.InvalidRecords);
    }

    [Theory]
    [InlineData("ca.example; accountdigest=sha-256/abc; policy=wildcard", "sha-256/abc", true, null)]
    [InlineData("CA.example.; AccountURI=https://ca.example/acct/1", "https://ca.example/acct/1", false, null)]
    [InlineData("ca.example; accountdigest=sha-256/abc; persistUntil=4102444800; later=1; later=2", "sha-256/abc", false, null)]
    [InlineData("ca.example; accountdigest=sha-256/abc; persistUntil=1000000000", "sha-256/abc", false, "it ended on 2001-09-09")]
    [InlineData("ca.example; accountdigest=sha-256/abc; persistUntil=+5", "sha-256/abc", false, "persistUntil is not a UNIX time")]
    [InlineData("ca.example; accounturi=not-a-uri", "not-a-uri", false, "its account is not an address")]
    [InlineData("ca.example; policy=wildcard", null, true, "it does not name an account")]
    [InlineData("ca.example; policy=wildcard; policy=wildcard", null, false, "it names policy more than once")]
    public async Task StandingPermissionsAreRead(string text, string? account, bool wildcard, string? problem) {
        CAAAnalysis caa = await VerifyAsync(text);

        PersistentValidationRecord record = Assert.Single(caa.PersistentValidations);
        Assert.Equal(("ca.example", account, wildcard, problem), (record.Issuer, record.Account, record.Wildcard, record.Problem));
        Assert.Equal(problem != null, caa.Assessments.Any(finding => finding.Code == CaaCodes.PersistentValidationUnusable));
        Assert.Equal(problem == null, caa.Assessments.Any(finding => finding.Code == CaaCodes.PersistentValidationPresent));
    }

    [Fact]
    public async Task ARecordInSeveralStringsIsReadAsOne() {
        CAAAnalysis caa = await VerifyAsync("\"ca.ex\" \"ample; accountdigest=sha-2\" \"56/abc\"");

        PersistentValidationRecord record = Assert.Single(caa.PersistentValidations);
        Assert.Equal(("ca.example", "sha-256/abc", null), (record.Issuer, record.Account, record.Problem));
    }

    [Theory]
    [InlineData("v=spf1 -all")]
    [InlineData("v=DMARC1; p=none")]
    [InlineData("hello")]
    public async Task OtherTextFromAWildcardIsIgnored(string text) {
        CAAAnalysis caa = await VerifyAsync(text);

        Assert.Empty(caa.PersistentValidations);
        Assert.True(caa.PersistentValidationsRead);
        Assert.DoesNotContain(caa.Assessments, finding => finding.Code!.Contains("PersistentValidation"));
    }

    [Fact]
    public async Task AFailedLookupOfStandingPermissionsKeepsTheCaaResult() {
        CAAAnalysis caa = await VerifyAsync(null);

        Assert.Empty(caa.PersistentValidations);
        Assert.False(caa.PersistentValidationsRead);
        Assert.Contains(caa.Assessments, finding => finding.Code == CaaCodes.PersistentValidationNotChecked);
        Assert.DoesNotContain(DomainDetective.Views.Converters.Convert(caa).Positives, advice => advice.Code == CaaCodes.PersistentValidationNotChecked);
        Assert.Equal(new[] { "ca.example" }, caa.CanIssueCertificatesForDomain);
    }

    private static async Task<CAAAnalysis> VerifyAsync(string? permission) {
        var health = new DomainHealthCheck();
        health.DnsConfiguration.QueryDnsResponseOverride = (name, type, _) => {
            DnsAnswer? answer = type == DnsRecordType.CAA ? new DnsAnswer { Name = name, Type = type, DataRaw = "0 issue \"ca.example\"" }
                : name == "_validation-persist.example.com" && permission != null ? new DnsAnswer { Name = name, Type = type, DataRaw = permission } : null;
            return Task.FromResult(new DnsResponse {
                Status = answer == null ? DnsResponseCode.ServerFailure : DnsResponseCode.NoError,
                Answers = answer is { } found ? new[] { found } : Array.Empty<DnsAnswer>()
            });
        };
        await health.VerifyCAA("example.com");
        return health.CAAAnalysis;
    }
}
