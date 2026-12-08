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
}
