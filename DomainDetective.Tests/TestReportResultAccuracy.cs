using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Threading.Tasks;
using DomainDetective.Reports;
using DomainDetective.Reports.Office;
using DomainDetective.Views;

namespace DomainDetective.Tests;

public class TestReportResultAccuracy {
    private static SpfRecordInfo Spf(string summary, AssessmentSeverity? severity = null) {
        var view = new SpfRecordInfo { Check = HealthCheckType.SPF, Subject = "example.com", SpfRecordExists = true, Summary = summary };
        if (severity is { } level) {
            view.Assessments = new[] { new Assessment { Severity = level, Code = "SPF.Test", Message = summary } };
        }
        return view;
    }

    [Fact]
    public async Task ControlCharactersFromDnsDoNotBreakWordOrPdf() {
        const string text = "v=spf1 \u0001\u001b[31m -all \ud800 \ud83d\ude00";
        DomainAssessmentReport report = DomainAssessmentBuilder.Build(new object[] { Spf(text, AssessmentSeverity.Warning) });
        CheckAssessment check = Assert.Single(Assert.Single(report.Domains).Checks);
        Assert.Contains("\\u0001\\u001B[31m -all \\uD800 \ud83d\ude00", Assert.Single(check.Findings).Message);

        string root = Path.Combine(Path.GetTempPath(), "dd-control-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(root);
        try {
            CompositionExportResult result = await CompositionExportService.ExportAsync(new CompositionExportRequest {
                // Whether a PDF can show an emoji depends on the fonts of the computer.
                Items = new object[] { Spf(text.Replace("\ud83d\ude00", string.Empty), AssessmentSeverity.Warning) },
                Formats = new[] { ReportFormat.Word, ReportFormat.Pdf, ReportFormat.Excel },
                ExportPath = Path.Combine(root, "report.docx"), OpenInBrowser = false
            });
            Assert.All(result.Reports, item => Assert.True(item.Success, item.ErrorMessage));
            Assert.Equal(3, Directory.GetFiles(root).Length);
        } finally {
            Directory.Delete(root, true);
        }
    }

    [Theory]
    [InlineData("Verification.Check.Failed")]
    [InlineData("Verification.Check.Canceled")]
    [InlineData("Verification.Check.NotRun")]
    public void ACheckThatDidNotFinishIsIncompleteAndNotAnError(string code) {
        var failure = new CheckFailureInfo(HealthCheckType.CAA, new Assessment {
            Severity = AssessmentSeverity.Error, Code = code, Target = "example.com", Message = "Something unexpected happened"
        });
        CheckAssessment check = Assert.Single(Assert.Single(DomainAssessmentBuilder.Build(new object[] { failure }).Domains).Checks);
        Assert.Equal(CheckOutcome.Incomplete, check.Outcome);
        Assert.Equal(0, check.ErrorCount);
    }

    [Fact]
    public void NewerResultsReplaceThoseOfAMissingDomain() {
        SpfRecordInfo older = Spf("No SPF record", AssessmentSeverity.Error);
        SpfRecordInfo newer = Spf("SPF published");
        DomainAssessment domain = Assert.Single(DomainAssessmentBuilder.Build(new object[] {
            older, new DomainNotFoundInfo("example.com"), newer
        }).Domains);
        CheckAssessment check = Assert.Single(domain.Checks);
        Assert.False(domain.NotFound);
        Assert.Same(newer, Assert.Single(check.Sources));
        Assert.Equal(CheckOutcome.Pass, check.Outcome);

        DomainAssessment missing = Assert.Single(DomainAssessmentBuilder.Build(new object[] {
            newer, older, new DomainNotFoundInfo("example.com")
        }).Domains);
        Assert.True(missing.NotFound);
        Assert.Equal(CheckOutcome.Info, Assert.Single(missing.Checks).Outcome);
    }

    [Fact]
    public void DmarcReportsWithoutOptionalFieldsAreRead() {
        string path = Path.GetTempFileName();
        try {
            File.WriteAllText(path, """
                <?xml version="1.0" encoding="UTF-8" ?>
                <feedback>
                  <report_metadata><org_name>example.net</org_name><email>reports@example.net</email><report_id>1</report_id>
                    <date_range><begin>1700000000</begin><end>1700086399</end></date_range></report_metadata>
                  <policy_published><domain>example.com</domain><adkim>r</adkim><aspf>r</aspf><p>reject</p><np>reject</np></policy_published>
                  <record>
                    <row><source_ip>192.0.2.1</source_ip><count>3</count>
                      <policy_evaluated><disposition>none</disposition><dkim>pass</dkim><spf>pass</spf></policy_evaluated></row>
                    <identifiers><header_from>example.com</header_from></identifiers>
                    <auth_results><spf><domain>example.com</domain><result>pass</result></spf></auth_results>
                  </record>
                </feedback>
                """);
            DmarcAggregateReport report = DmarcReportParser.Parse(path);
            Assert.Equal(3, Assert.Single(report.Records).Count);
            Assert.Empty(report.ValidationMessages);
        } finally {
            File.Delete(path);
        }
    }

    [Fact]
    public async Task WhoisUsesTheSystemResolverWhenTheChosenDnsServerFails() {
        string? asked = null;
        var whois = new WhoisAnalysis {
            Timeout = TimeSpan.FromSeconds(5),
            IanaQueryOverride = _ => Task.FromResult("unexpected"),
            SystemLookupOverride = host => { asked = host; return Task.FromResult(false); }
        };
        whois.DnsConfiguration.QueryDnsResponseOverride = (_, _, _) => throw new IOException("unreachable");
        await Record.ExceptionAsync(() => whois.QueryWhoisServer("example.unlisted"));
        Assert.Equal("unlisted.whois-servers.net", asked);
    }

    [Fact]
    public void OnlyResultsFromDnsShowThatAMissingDomainIsBack() {
        var whois = new WhoisInfo { Check = HealthCheckType.WHOIS, Subject = "example.com", Status = "OK", NameServers = Array.Empty<string>(), Assessments = Array.Empty<Assessment>() };
        DomainAssessment domain = Assert.Single(DomainAssessmentBuilder.Build(new object[] {
            Spf("No SPF record", AssessmentSeverity.Error), new DomainNotFoundInfo("example.com"), whois
        }).Domains);
        Assert.True(domain.NotFound);
        Assert.All(domain.Checks, check => Assert.Equal(0, check.ErrorCount));
    }

    [Fact]
    public void AFailedLookupDoesNotShowThatAMissingDomainIsBack() {
        var failed = new SpfRecordInfo { Check = HealthCheckType.SPF, Subject = "example.com", DnsQueryFailed = true };
        Assert.True(Assert.Single(DomainAssessmentBuilder.Build(new object[] { new DomainNotFoundInfo("example.com"), failed }).Domains).NotFound);

        foreach (object[] retry in new[] { new object[] { failed, Spf("SPF published") }, new object[] { Spf("SPF published"), failed } }) {
            DomainAssessment domain = Assert.Single(DomainAssessmentBuilder.Build(new object[] { new DomainNotFoundInfo("example.com") }.Concat(retry).ToArray()).Domains);
            Assert.False(domain.NotFound);
            Assert.Equal(retry[0] == failed ? CheckOutcome.Pass : CheckOutcome.Incomplete, Assert.Single(domain.Checks).Outcome);
        }
    }

    [Fact]
    public void APublishedRecordShowsThatTheDomainIsBackEvenWhenAnIncludeFails() {
        SpfRecordInfo published = Spf("DNS query for include.example.net failed", AssessmentSeverity.Warning);
        published.Assessments = new[] { new Assessment { Severity = AssessmentSeverity.Warning, Code = "SPF.Query.Failed", Message = "DNS query for include.example.net failed" } };
        DomainAssessment domain = Assert.Single(DomainAssessmentBuilder.Build(new object[] { new DomainNotFoundInfo("example.com"), published }).Domains);
        Assert.False(domain.NotFound);
        Assert.Equal(CheckOutcome.Warning, Assert.Single(domain.Checks).Outcome);
    }

    [Fact]
    public void AFailedLookupInAViewWithoutItsCheckDoesNotShowThatTheDomainIsBack() {
        // Views built by hand often leave Check at its default, DMARC.
        var caa = new CaaInfo { Subject = "example.com", Assessments = new[] {
            new Assessment { Severity = AssessmentSeverity.Warning, Code = "CAA.QueryFailed", Message = "The CAA lookup failed" }
        } };
        Assert.True(Assert.Single(DomainAssessmentBuilder.Build(new object[] { new DomainNotFoundInfo("example.com"), caa }).Domains).NotFound);
    }

    [Fact]
    public void FindingsFromBeforeTheDomainWasMissingDoNotCountAgainstNewerResults() {
        AssessmentEvidenceInfo Finding(string message) => new("example.com", new[] {
            new Assessment { Severity = AssessmentSeverity.Error, Category = "SPF", Code = "SPF.Test", Message = message }
        });
        CheckAssessment check = Assert.Single(Assert.Single(DomainAssessmentBuilder.Build(new object[] {
            Finding("older"), new DomainNotFoundInfo("example.com"), Spf("SPF published")
        }).Domains).Checks);
        Assert.Equal(CheckOutcome.Pass, check.Outcome);
        check = Assert.Single(Assert.Single(DomainAssessmentBuilder.Build(new object[] {
            new DomainNotFoundInfo("example.com"), Spf("SPF published"), Finding("newer")
        }).Domains).Checks);
        Assert.Equal(CheckOutcome.Error, check.Outcome);
    }
}
