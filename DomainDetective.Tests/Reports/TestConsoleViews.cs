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
}
