using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using ConsoleMonster;
using ConsoleMonster.Capabilities;
using ConsoleMonster.Input;
using ConsoleMonster.Interactive;
using ConsoleMonster.Layout;
using DnsClientX;
using DomainDetective.Network;
using DomainDetective.Reports;
using DomainDetective.Reports.Console;
using DomainDetective.Views;
using Xunit;

namespace DomainDetective.Tests.Reports;

public class TestConsoleViews {
    private static string Render(IWidget view) => Terminal.RenderText(view, TerminalProfile.Fixed(120, 40, ColorDepth.None, GlyphTier.Ascii));

    private static DnsPropagationResult Answer(int server, CountryId country, params string[] records) => new() {
        Server = new PublicDnsEntry { IPAddress = IPAddress.Parse($"192.0.2.{server}"), Country = country },
        RecordType = DnsRecordType.A, Records = records, Success = records.Length > 0
    };

    [Fact]
    public void Propagation_CountsSilentServersApartFromDifferentAnswers() {
        string text = Render(DnsPropagationConsoleView.Build("example.com", DnsRecordType.A, new[] {
            Answer(1, CountryId.Germany, "198.51.100.10"), Answer(2, CountryId.Germany, "198.51.100.10"),
            Answer(3, CountryId.Japan, "203.0.113.7"), Answer(4, CountryId.Brazil)
        }));

        Assert.Matches(@"Most common answer\s+2", text);
        Assert.Matches(@"Another answer\s+1", text);
        Assert.Matches(@"No answer\s+1", text);
        Assert.Matches("(?s)198\\.51\\.100\\.10.*203\\.0\\.113\\.7", text);
        Assert.Matches("(?s)No answer from.*192\\.0\\.2\\.4", text);
        Assert.Matches(@"Japan, 1 server.*0%", text);
        Assert.Matches(@"Brazil, 1 server.*no answer", text);
    }

    [Fact]
    public void Propagation_KeepsTheCaseOfTextAnswers() {
        DnsPropagationResult Text(int server, string value) => new() {
            Server = new PublicDnsEntry { IPAddress = IPAddress.Parse($"192.0.2.{server}") }, RecordType = DnsRecordType.TXT, Records = new[] { value }, Success = true
        };
        string text = Render(DnsPropagationConsoleView.Build("example.com", DnsRecordType.TXT, new[] { Text(1, "token=AbC"), Text(2, "token=AbC"), Text(3, "token=abc") }));

        Assert.Matches("(?s)token=AbC.*token=abc", text);
        Assert.Matches(@"Another answer\s+1", text);
    }

    [Theory]
    [InlineData("Desired state requires DMARC policy in [reject], but found 'none'.", "DMARC policy in [reject]", "'none'")]
    [InlineData("Desired state requires a DMARC record, but none was found.", "a DMARC record", "nothing")]
    [InlineData("Desired state requires uniform serials, but it was not uniform.", null, "Desired state requires uniform serials, but it was not uniform.")]
    public void Baseline_SeparatesRequiredFromFoundOnlyWhenTheMessageStatesBoth(string message, string? required, string found) =>
        Assert.Equal((required, found), DesiredStateConsoleView.Split(message));

    [Fact]
    public void InventoryLists_SayHowMuchIsLeftOut() {
        var summary = new CertificateInventorySummary { UniqueEndpointCount = 9, ExpiredEndpointCount = 1, ExpiringSoonEndpointCount = 3 };
        summary.ExpiringSoon.Add(new CertificateExpiringEndpoint { Host = "mail.example.com", Port = 25, DaysToExpire = 3 });
        string expiring = Render(CertificateInventoryConsoleView.Build(summary, 30));
        Assert.Contains("mail.example.com:25", expiring);
        Assert.Contains("and 2 more", expiring);

        var risk = new CertificateInventoryRiskSummary { EndpointCount = 94, MatchedEndpointCount = 4, HighCount = 4, NoRiskCount = 90, EndpointsTruncatedByMaxEndpoints = 3 };
        risk.Endpoints.Add(new CertificateInventoryEndpointRisk { Host = "old.example.com", Port = 443, Severity = "High", Score = 70, DaysToExpire = -12, Reasons = { "CertificateExpired" } });
        string risky = Render(CertificateInventoryConsoleView.Build(risk));
        Assert.Contains("expired 12 days ago", risky);
        Assert.Contains("and 3 more", risky);
    }

    [Fact]
    public void History_ShowsAnOldChangeWithoutInventingANewOne() {
        var drift = new CertificateInventoryDriftSummary { EndpointCount = 1, EndpointsWithAnyChange = 1 };
        drift.Endpoints.Add(new CertificateInventoryEndpointDrift { Host = "www.example.com", Port = 443, IssuerChanged = true, PreviousIssuer = "Second CA", CurrentIssuer = "Second CA" });
        string text = Render(CertificateInventoryConsoleView.Build(drift));
        Assert.Contains("issuer: Second CA, was different before", text);
    }

    [Fact]
    public void EmptyLists_DoNotClaimThereIsNothingWhenALimitHidTheRows() {
        string[] views = {
            Render(CertificateInventoryConsoleView.Build(new CertificateInventoryRiskSummary { HighCount = 4, EndpointsTruncatedByMaxEndpoints = 4 })),
            Render(CertificateInventoryConsoleView.Build(new CertificateInventoryDiffSummary { ChangedCount = 4, EndpointsTruncatedByMaxEndpoints = 4 })),
            Render(CertificateInventoryConsoleView.Build(new CertificateInventorySummary { ExpiringSoonEndpointCount = 4 })),
            Render(CertificateInventoryConsoleView.Build(new CertificateInventoryPolicyDriftSummary { EndpointsWithAnyPolicyChange = 4, EndpointsTruncatedByMaxEndpoints = 4 })),
            Render(CertificateInventoryConsoleView.Build(new CertificateInventoryReuseSummary { MultiEndpointCertificateCount = 4, CertificatesTruncatedByMaxCertificates = 4 }))
        };
        Assert.All(views, static view => Assert.Contains("4 not listed because of the row limit.", view));
    }

    [Fact]
    public void Snapshots_WithoutTheirEntriesAreNotCountedAsEmpty() {
        string text = Render(CertificateInventoryConsoleView.Build(new[] { new CertificateInventorySnapshot { EntriesOmitted = true } }, leftOut: 2));
        Assert.Contains("snapshots were loaded without", text);
        Assert.Contains("2 more snapshots matched", text);
    }

    [Fact]
    public void Changes_ListUnchangedEndpointsWhenTheyWereAskedFor() {
        var diff = new CertificateInventoryDiffSummary { UnchangedCount = 1 };
        diff.Endpoints.Add(new CertificateInventoryEndpointDiff { Host = "same.example.com", Port = 443, Status = "Unchanged" });
        Assert.Contains("same.example.com:443", Render(CertificateInventoryConsoleView.Build(diff)));
    }

    [Theory]
    [InlineData(-3, "days since it expired")]
    [InlineData(0, "It expired less than a day ago.")]
    [InlineData(1, "days until it expires")]
    public void Rdap_TellsExpiredFromExpiring(int days, string expected) {
        Assert.Contains(expected, Render(LookupConsoleView.Build(new RdapInfo { Subject = "example.com", DaysUntilExpiration = days, NameServers = new[] { "ns1.example.com" } })));
    }

    [Fact]
    public void Email_ShowsTheWholeGravatarAddress() {
        const string url = "https://www.gravatar.com/avatar/0123456789abcdef0123456789abcdef?d=404";
        var email = new EmailAddressValidationAnalysis();
        email.Misc.GravatarUrl = url;
        Assert.Contains(url, Render(LookupConsoleView.Build(email)));
    }

    [Fact]
    public void Check_ShowsItsVerdictAndEvidence() {
        string text = Render(ResultConsoleView.Build(new NtpInfo {
            Check = HealthCheckType.NTP, Subject = "time.example.com:123", Summary = "NTP answered on 1 server(s)",
            Servers = new[] { new NtpServerInfo { Server = "time.example.com:123", Answered = true, OffsetMilliseconds = 12.5, Stratum = 2 } }
        })!);

        Assert.Contains("NTP answered on 1 server(s)", text);
        Assert.Contains("12.5", text);
        string nothing = Render(ResultConsoleView.Build(new RpkiInfo { Check = HealthCheckType.RPKI, Subject = "example.com", Summary = "No addresses to check" })!);
        Assert.Contains("No addresses to check", nothing);
        Assert.DoesNotContain("100/100", nothing);
        string unauthorized = Render(ResultConsoleView.Build(new RpkiInfo { Check = HealthCheckType.RPKI, Subject = "example.com", TotalChecked = 1, Summary = "0 of 1 addresses have a valid route origin" })!);
        Assert.DoesNotContain("100/100", unauthorized);
        var failed = DomainAssessmentBuilder.Build(new[] { new RpkiInfo { Check = HealthCheckType.RPKI, Subject = "example.com", TotalChecked = 1, Assessments = new[] { new Assessment { Severity = AssessmentSeverity.Warning, Code = "RPKI.Query.Failed", Message = "Lookup failed" } } } });
        Assert.Equal((CheckOutcome.Incomplete, true), (failed.Domains[0].Checks[0].Outcome, failed.Domains[0].Checks[0].Scored));
        string address = Render(ResultConsoleView.Build(new DnsblInfo { Check = HealthCheckType.DNSBL, Summary = "192.0.2.1 is not listed" })!);
        Assert.Contains("192.0.2.1 is not listed", address);
        Assert.Null(ResultConsoleView.Build(new object()));
        Assert.Null(ResultConsoleView.Build("text"));
    }

    [Fact]
    public void Network_NamesTheHolderAndTheNestedAbuseContact() {
        const string json = """
            {"handle":"NET-1","startAddress":"192.0.2.0","endAddress":"192.0.2.255","name":"EXAMPLE-NET","cidr0_cidrs":[{"v4prefix":"192.0.2.0","length":24}],
             "entities":[{"handle":"ORG-1","roles":["registrant"],"vcardArray":["vcard",[["fn",{},"text","Example Networks"]]],
               "entities":[{"handle":"ABUSE-1","roles":["abuse"],"vcardArray":["vcard",[["fn",{},"text","Abuse Desk"],["email",{},"text","abuse@example.net"]]]}]}]}
            """;
        string text = Render(ResultConsoleView.Build(System.Text.Json.JsonSerializer.Deserialize<RdapIpNetwork>(json, RdapJson.Options))!);

        Assert.Contains("192.0.2.0/24", text);
        Assert.Contains("Example Networks", text);
        Assert.Matches(@"Email\s+abuse@example\.net", text);
    }

    [Fact]
    public void Registry_AnswersWithNullListsAndAPlainBlockAreShown() {
        const string network = """{"startAddress":"192.0.2.0","endAddress":"192.0.2.255","cidr":"192.0.2.0/24","entities":[null,{"handle":"ORG-1","roles":null,"status":null,"entities":null,"events":null}]}""";
        const string server = """{"ldhName":"ns1.example.net","status":null,"events":null}""";

        string text = Render(ResultConsoleView.Build(System.Text.Json.JsonSerializer.Deserialize<RdapIpNetwork>(network, RdapJson.Options))!);
        Assert.Contains("192.0.2.0/24", text);
        Assert.Contains("ORG-1", text);
        Assert.Contains("ORG-1", Render(ResultConsoleView.Build(System.Text.Json.JsonSerializer.Deserialize<RdapIpNetwork>(network, RdapJson.Options)!.Entities![1])!));
        Assert.Contains("ns1.example.net", Render(ResultConsoleView.Build(System.Text.Json.JsonSerializer.Deserialize<RdapNameserver>(server, RdapJson.Options))!));
    }

    [Theory]
    [InlineData("3 1 1 abcd", "4 characters, expected 64")]
    [InlineData("3 1 abcd", "3 fields, expected 4")]
    [InlineData("bogus 1 1 abcd", "'bogus' is not numeric")]
    public async Task Smimea_ShowsInvalidRecordsAsPublished(string record, string problem) {
        var analysis = new SMIMEAAnalysis { Subject = "\"first last\"@example.com" };
        await analysis.AnalyzeSMIMEARecords(new[] { new DnsClientX.DnsAnswer { DataRaw = record, Type = DnsClientX.DnsRecordType.SMIMEA } }, new InternalLogger());

        string text = Render(ResultConsoleView.Build(Converters.Convert(analysis))!);

        Assert.Contains(problem, text);
        Assert.Contains(record, text, StringComparison.OrdinalIgnoreCase); // The DNS library writes the data in upper case.
        Assert.DoesNotContain("100/100", text);

        await analysis.AnalyzeSMIMEARecords(new[] { new DnsClientX.DnsAnswer { DataRaw = "3 1 1 " + new string('A', 64), Type = DnsClientX.DnsRecordType.SMIMEA } }, new InternalLogger());
        Assert.DoesNotContain(analysis.Assessments, item => item.Severity == AssessmentSeverity.Warning);
    }

    [Fact]
    public void NameServer_ShowsItsRegisteredAddresses() {
        const string json = """{"ldhName":"NS1.EXAMPLE.NET","ipAddresses":{"v4":["192.0.2.53"],"v6":["2001:db8::53"]},"status":["active"]}""";
        string text = Render(ResultConsoleView.Build(System.Text.Json.JsonSerializer.Deserialize<RdapNameserver>(json, RdapJson.Options))!);

        Assert.Contains("ns1.example.net", text);
        Assert.Contains("192.0.2.53", text);
        Assert.Contains("2001:db8::53", text);
    }

    [Fact]
    public void Subnet_ShowsWhatItsFamilyHas() {
        string four = Render(ResultConsoleView.Build(IpSubnetCalculator.Describe("192.0.2.0/24"))!);
        string six = Render(ResultConsoleView.Build(IpSubnetCalculator.Describe("2001:db8::/64"))!);

        Assert.Matches(@"Broadcast\s+192\.0\.2\.255", four);
        Assert.Matches(@"Usable\s+254", four);
        Assert.DoesNotContain("Broadcast", six);
        Assert.Contains("18,446,744,073,709,551,616", six);
    }

    [Fact]
    public void FailureReport_SaysWhatFailedAndWhoSentIt() {
        string text = Render(ResultConsoleView.Build(new DmarcForensicReport { SourceIp = "192.0.2.25", HeaderFrom = "example.com", AuthFailure = "dmarc", DeliveryResult = "reject" })!);

        Assert.Contains("Failed: dmarc", text);
        Assert.Contains("decision: reject", text);
        Assert.Matches(@"Sent by\s+192\.0\.2\.25", text);
        string unknown = Render(ResultConsoleView.Build(new DmarcForensicReport { SourceIp = "192.0.2.25", HeaderFrom = "example.com" })!);
        Assert.Contains("does not say what failed", unknown);
    }

    [Fact]
    public void Message_LeavesOutEmptyFieldsAndSections() {
        var health = new DomainHealthCheck();
        string text = Render(ResultConsoleView.Build(health.AnalyzeMessageHeaders("From: sender@example.com\r\nTo: recipient@example.com\r\nSubject: Invoice\r\n"))!);

        Assert.Contains("Invoice", text);
        Assert.Contains("What the evidence shows", text);
        Assert.DoesNotContain("SpamAssassin", text);
        Assert.DoesNotContain("ARC instances", text);
    }

    [Fact]
    public void Browser_ShowsTheEvidenceOfTheSelectedCheck() {
        var report = new DomainAssessmentReport { Title = "Example" };
        report.Domains.Add(new DomainAssessment {
            Domain = "example.com",
            Checks = {
                new CheckAssessment { Key = "spf", Title = "SPF", Area = AnalysisArea.Mail, Outcome = CheckOutcome.Pass, Evidence = { new CheckEvidence { Title = "Record", Text = "v=spf1 -all" } } },
                new CheckAssessment { Key = "dmarc", Title = "DMARC", Area = AnalysisArea.Mail, Outcome = CheckOutcome.Error, Facts = { new CheckFact { Label = "Policy", Value = "none" } }, Evidence = { new CheckEvidence { Title = "Record", Text = "v=DMARC1; p=none" } } }
            }
        });

        string opened = Screen(report, "wait:50");
        Assert.Contains("v=DMARC1; p=none", opened); // The problem comes first.
        Assert.Matches(@"Policy\s+none", opened);
        Assert.DoesNotContain("v=spf1 -all", opened);
        Assert.Contains("v=spf1 -all", Screen(report, "Down wait:50"));
    }

    private static string Screen(DomainAssessmentReport report, string keys) {
        var capture = new ScreenCapture(120, 26);
        try {
            AssessmentConsoleBrowser.Run(report, new InteractiveOptions {
                Mode = InteractionMode.Rich, Capture = capture, Profile = TerminalProfile.Fixed(120, 26), Input = new ScriptedInput(keys) { RealTime = true }
            });
        } catch (InputClosedException) {
            // The keys end while the browser is open, which leaves the last frame to read.
        }
        return capture.LastFrame!.ToPlainText();
    }

    [Fact]
    public void Propagation_SaysHowManyServersAnswered() {
        string text = Render(DnsPropagationConsoleView.Build("example.com", DnsRecordType.A,
            Enumerable.Range(1, 9).Select(static server => server == 1 ? Answer(server, CountryId.Germany, "198.51.100.10") : Answer(server, CountryId.Japan)).ToArray()));

        Assert.Contains("1 of 9 servers answered", text);
    }
}
