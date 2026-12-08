using DomainDetective.Reports;
using DomainDetective.Reports.Html;
using DomainDetective.Views;

namespace DomainDetective.Tests.Reports;

public class TestAssessmentCertificateChain {
    [Fact]
    public void Render_CertificateChain_ShowsKeyPerCertificateAndConcern() {
        var view = new CertificateInfo {
            Subject = "example.test", Check = HealthCheckType.CERT, Status = "Warning",
            ChainsToPublicRoot = true,
            ChainCertificates = new[] {
                new CertificateChainEntryInfo { Position = 0, Role = "Leaf", Name = "www.example.test", Key = "RSA 2048", Signature = "SHA-256" },
                new CertificateChainEntryInfo { Position = 1, Role = "Intermediate", Name = "Example CA", Key = "EC P-256", Signature = "SHA-384",
                    Concern = "P-256 CA key: Chrome plans to distrust it from 2027-03-15" },
                new CertificateChainEntryInfo { Position = 2, Role = "Root", Name = "Example Root", Key = "EC P-384", Signature = "SHA-384" }
            }
        };

        string html = System.Net.WebUtility.HtmlDecode(AssessmentHtmlReport.Render(DomainAssessmentBuilder.Build(new object[] { view })));

        Assert.Contains("Chain certificates", html);
        Assert.Contains("EC P-256", html);
        Assert.Contains("P-256 CA key: Chrome plans to distrust it from 2027-03-15", html);
    }

    [Fact]
    public void Render_DomainCard_NamesTheLeafKeyAsTheChainTableDoes() {
        var view = new CertificateInfo {
            Subject = "example.test", Check = HealthCheckType.CERT, Status = "Ok",
            KeyAlgorithm = "ECC", KeySize = 256, SubjectAlternativeNames = new[] { "example.test" },
            ValidFrom = DateTime.UtcNow.AddDays(-10), ValidTo = DateTime.UtcNow.AddDays(80),
            ChainCertificates = new[] {
                new CertificateChainEntryInfo { Position = 0, Role = "Leaf", Name = "example.test", Key = "EC P-256", Signature = "SHA-256" }
            }
        };

        string html = System.Net.WebUtility.HtmlDecode(AssessmentHtmlReport.Render(DomainAssessmentBuilder.Build(new object[] { view })));

        Assert.DoesNotContain("ECC · 256", html);
        Assert.Contains("· EC P-256", html);
    }

    [Fact]
    public void Build_SeveralDomains_SummarizesP256ExposureByCa() {
        object[] views = {
            Website("a.example", ChromeP256Verdict.Affected, "Example Public ECC CA P-256", "AA11"),
            Website("b.example", ChromeP256Verdict.Affected, "Example Public ECC CA P-256", "AA11"),
            Website("c.example", ChromeP256Verdict.Affected, "Example Cloud ECC CA P-256", "BB22"),
            Website("d.example", ChromeP256Verdict.NotAffected, null, null),
            Website("e.example", ChromeP256Verdict.NotPublic, null, null)
        };

        DomainAssessmentReport report = DomainAssessmentBuilder.Build(views);
        string html = System.Net.WebUtility.HtmlDecode(AssessmentHtmlReport.Render(report));

        ChromeP256Summary p256 = report.ChromeP256!;
        Assert.Equal((5, 3, 1, 1), (p256.Domains, p256.Affected, p256.NotAffected, p256.NotPublic));
        Assert.Equal(new[] { "a.example", "b.example" }, p256.Groups[0].Domains);
        Assert.Equal("AA11", p256.Groups[0].Thumbprint);
        Assert.Contains("3 of 5 domains are served through a P-256 CA key", html);
        Assert.Contains("Example Cloud ECC CA P-256", html);
    }

    private static CertificateInfo Website(string domain, ChromeP256Verdict verdict, string? ca, string? thumbprint) => new() {
        Subject = domain, Check = HealthCheckType.CERT, Status = "Ok", ChromeP256Verdict = verdict, ChainsToPublicRoot = verdict != ChromeP256Verdict.NotPublic,
        ChromeP256Ca = ca == null ? null : new ChromeP256CaInfo {
            Name = ca, Role = "Intermediate", Key = "EC P-256", Thumbprint = thumbprint!, NotAfter = new System.DateTime(2029, 2, 20, 0, 0, 0, System.DateTimeKind.Utc)
        }
    };
}
