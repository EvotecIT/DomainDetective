using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading.Tasks;
using ConsoleMonster;
using ConsoleMonster.Capabilities;
using DomainDetective.Reports;
using DomainDetective.Reports.Console;
using DomainDetective.Views;
using Xunit;

namespace DomainDetective.Tests.Reports {
    public class TestAssessmentConsoleReport {
        private static string Render(DomainAssessmentReport report, int width = 120, AssessmentConsoleOptions? options = null) =>
            Terminal.RenderText(AssessmentConsoleReport.Build(report, options), TerminalProfile.Fixed(width, 40, ColorDepth.None, GlyphTier.Ascii));

        private static Assessment Finding(AssessmentSeverity severity, string message) => new() { Severity = severity, Code = "Test.Finding", Message = message };

        private static DmarcRecordInfo Dmarc(string domain, string message, AssessmentSeverity severity = AssessmentSeverity.Error) => new() {
            Check = HealthCheckType.DMARC, Area = AnalysisArea.Mail, Subject = domain, Assessments = new[] { Finding(severity, message) }
        };

        private static MxInfo Mx(string domain, params Assessment[] findings) => new() {
            Check = HealthCheckType.MX, Area = AnalysisArea.Mail, Subject = domain, Assessments = findings
        };

        private static async Task<SpfRecordInfo> SpfAsync(string record, Dictionary<string, string>? included = null) {
            var health = new DomainHealthCheck();
            foreach (KeyValuePair<string, string> entry in included ?? new Dictionary<string, string>()) {
                health.SpfAnalysis.TestSpfRecords[entry.Key] = entry.Value;
            }
            await health.CheckSPF(record);
            SpfRecordInfo view = Converters.Convert(health.SpfAnalysis);
            view.Check = HealthCheckType.SPF;
            view.Area = AnalysisArea.Mail;
            view.Subject = "example.org";
            return view;
        }

        [Fact]
        public void FixFirst_ListsErrorsBeforeWarningsAndCountsTheRest() {
            DomainAssessmentReport report = DomainAssessmentBuilder.Build(new object[] {
                Mx("example.org", Finding(AssessmentSeverity.Warning, "One mail server only.")),
                Dmarc("example.org", "No DMARC record published.")
            });

            string all = Render(report);
            Assert.True(all.IndexOf("No DMARC record published.", StringComparison.Ordinal) < all.IndexOf("One mail server only.", StringComparison.Ordinal));

            string first = Render(report, options: new AssessmentConsoleOptions { FixFirstCount = 1 });
            Assert.Contains("No DMARC record published.", first);
            Assert.DoesNotContain("One mail server only.", first);
            Assert.Contains("and 1 more", first);
        }

        [Fact]
        public void SeveralDomains_StartWithOneTable() {
            string text = Render(DomainAssessmentBuilder.Build(new object[] {
                Dmarc("a.example", "No DMARC record published."), Mx("b.example")
            }, new DomainAssessmentOptions { Title = "Two domains" }));

            Assert.Contains("Two domains", text);
            string summary = text.Substring(0, text.IndexOf("Overall", StringComparison.Ordinal));
            Assert.Contains("a.example", summary);
            Assert.Contains("b.example", summary);
        }

        [Theory]
        [InlineData(60)]
        [InlineData(120)]
        public void EveryCheckIsNamedAtAnyWidth(int width) {
            DomainAssessmentReport report = DomainAssessmentBuilder.Build(new object[] { Mx("example.org"), Dmarc("example.org", "No DMARC record published.") });

            string text = Render(report, width);

            Assert.All(report.Domains[0].Checks, check => Assert.Contains(check.Title, text));
            Assert.All(text.Split('\n'), line => Assert.True(line.TrimEnd('\r').Length <= width));
        }

        [Fact]
        public void TextFromDns_CannotSendTerminalCommandsOrMarkup() {
            DomainAssessmentReport report = DomainAssessmentBuilder.Build(new object[] { Dmarc("example.org", "Bad tag \u001b]0;owned\u0007 [red]x[/]") });

            string encoded = Terminal.RenderEncoded(AssessmentConsoleReport.Build(report), TerminalProfile.Fixed(120, 40));

            Assert.DoesNotContain("\u001b]0;", encoded, StringComparison.Ordinal);
            Assert.DoesNotContain("\u0007", encoded, StringComparison.Ordinal);
            Assert.Contains("[red]x[/]", encoded);
        }

        [Fact]
        public async Task SpfTree_AddsUpToTheCountedLookups() {
            SpfRecordInfo spf = await SpfAsync("v=spf1 include:a.example mx include:b.example -all a:never.example", new Dictionary<string, string> {
                ["a.example"] = "v=spf1 include:c.example ip4:192.0.2.1 -all",
                ["c.example"] = "v=spf1 a -all",
                ["b.example"] = "v=spf1 redirect=d.example",
                ["d.example"] = "v=spf1 ip4:192.0.2.2 -all"
            });

            List<SpfLookupView.Term> terms = SpfLookupView.Terms(spf.Mechanisms, spf.DnsLookupsCount)!;

            Assert.Equal(new[] { ("a.example", 3), ("mx", 1), ("b.example", 2) }, terms.Select(t => (t.Label, t.Lookups)));
            Assert.Equal(spf.DnsLookupsCount, terms.Sum(t => t.Lookups));
            Assert.Null(SpfLookupView.Terms(spf.Mechanisms, spf.DnsLookupsCount - 1));
        }

        [Fact]
        public async Task SpfLoop_KeepsTheTotalWithoutATree() {
            SpfRecordInfo spf = await SpfAsync("v=spf1 include:a.example mx -all", new Dictionary<string, string> {
                ["a.example"] = "v=spf1 include:b.example -all", ["b.example"] = "v=spf1 include:a.example a -all"
            });

            string text = Render(DomainAssessmentBuilder.Build(new object[] { spf }));

            Assert.Contains("SPF lookups", text);
            Assert.DoesNotContain("`-", text);
        }

        [Fact]
        public void Certificates_ShowTheEarliestExpiryPerHostSoonestFirst() {
            DomainAssessmentReport report = DomainAssessmentBuilder.Build(new object[] {
                new CertificateInfo { Check = HealthCheckType.CERT, Area = AnalysisArea.Web, Subject = "example.org", Url = "https://www.example.org/", ValidTo = DateTime.UtcNow, DaysToExpire = 60 },
                new WebsiteInfo {
                    Check = HealthCheckType.WEBSITE, Area = AnalysisArea.Web, Subject = "example.org", Assessments = Array.Empty<Assessment>(),
                    Certificate = new CertificateInfo { Url = "https://shop.example.org/", ValidTo = DateTime.UtcNow, DaysToExpire = 20 }
                },
                new MailTlsInfo {
                    Check = HealthCheckType.SMTPTLS, Area = AnalysisArea.Mail, Subject = "example.org", Assessments = Array.Empty<Assessment>(),
                    Servers = new[] {
                        new MailTlsServerInfo { HostName = "mail.example.org", Port = 25, CertificateNotAfter = DateTime.UtcNow, DaysToExpire = 40 },
                        new MailTlsServerInfo { HostName = "mail.example.org", Port = 25, CertificateNotAfter = DateTime.UtcNow, DaysToExpire = 9 },
                        new MailTlsServerInfo { HostName = "mail.example.org", Port = 25, Protocol = "None" }
                    }
                }
            });

            Assert.Equal(new[] { ("mail.example.org:25", 9), ("shop.example.org", 20), ("www.example.org", 60) }, CertificateExpiryView.Certificates(report.Domains[0]));
        }
    }
}
