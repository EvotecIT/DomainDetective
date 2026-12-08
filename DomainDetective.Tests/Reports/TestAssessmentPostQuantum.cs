using DomainDetective.Reports;
using DomainDetective.Reports.Html;
using DomainDetective.Views;

namespace DomainDetective.Tests.Reports;

public class TestAssessmentPostQuantum {
    [Fact]
    public void Build_SeveralDomains_SummarizesPostQuantumReadinessAndMarksEachDomain() {
        object[] views = {
            Website("a.example", "cloudflare-x25519mlkem768"),
            Website("b.example", "github-x25519"),
            Website("c.example", "badssl-tls12-ecdhe")
        };

        DomainAssessmentReport report = DomainAssessmentBuilder.Build(views);
        string html = System.Net.WebUtility.HtmlDecode(AssessmentHtmlReport.Render(report));

        PostQuantumReadinessSummary pq = report.PostQuantum!;
        Assert.Equal(new[] { "a.example" }, pq.Supported);
        Assert.Equal(new[] { "b.example: X25519", "c.example: TLS 1.2 only" }, pq.NotSupported.Select(static item => item.Domain + ": " + item.Reason));
        Assert.Contains("1 of 3 domains negotiate post-quantum key exchange (X25519MLKEM768)", html);
        Assert.Contains("Classical key exchange: TLS 1.2 only", html);
        // The per-domain chip reads the nested status fact, which a view-only member filter used to drop.
        Assert.Contains("Post-quantum X25519MLKEM768", html);
        Assert.Contains("no post-quantum · X25519", html);
        // NIST curves use the names the certificate key labels use, not the TLS registry names.
        Assert.Contains("no post-quantum · P-256", html);
    }

    [Fact]
    public void Summarize_DomainSeenInTwoChecks_CountsItOnce() {
        PostQuantumReadinessSummary pq = PostQuantumReadinessSummary.Summarize(new[] {
            ("a.example", Result("cloudflare-x25519mlkem768")),
            ("A.example", Result("cloudflare-x25519mlkem768")),
            ("b.example", Result("github-x25519"))
        });

        Assert.Equal(new[] { "a.example" }, pq.Supported);
        Assert.Equal(2, pq.Evaluated);
        Assert.Equal("1 of 2 domains negotiate post-quantum key exchange (X25519MLKEM768)", pq.Headline);
    }

    [Fact]
    public void Json_RoundTrip_KeepsThePostQuantumSummary() {
        DomainAssessmentReport report = DomainAssessmentBuilder.Build(new object[] {
            Website("a.example", "cloudflare-x25519mlkem768"),
            Website("b.example", "github-x25519")
        });

        PostQuantumReadinessSummary pq = DomainAssessmentJson.Deserialize(DomainAssessmentJson.Serialize(report, indented: false))!.PostQuantum!;

        Assert.Equal(new[] { "a.example" }, pq.Supported);
        Assert.Equal("b.example: X25519", pq.NotSupported.Select(static item => item.Domain + ": " + item.Reason).Single());
        Assert.Equal("1 of 2 domains negotiate post-quantum key exchange (X25519MLKEM768)", pq.Headline);
    }

    [Fact]
    public void Render_WebsiteOnlyResult_ShowsThePostQuantumChip() {
        byte[] bytes = TestPostQuantumKeyExchange.Recorded("cloudflare-x25519mlkem768");
        var website = new WebsiteInfo {
            Subject = "a.example", Check = HealthCheckType.WEBSITE, Status = "Ok",
            PostQuantumKeyExchange = PostQuantumKeyExchange.FromFlights(TlsServerFlight.TryParse(bytes, bytes.Length)!, null)
        };

        string html = System.Net.WebUtility.HtmlDecode(AssessmentHtmlReport.Render(DomainAssessmentBuilder.Build(new object[] { website })));

        Assert.Contains("Post-quantum X25519MLKEM768", html);
    }

    [Fact]
    public void Build_WebsiteViewsWithoutCertificate_SummarizesTheirReadiness() {
        DomainAssessmentReport report = DomainAssessmentBuilder.Build(new object[] {
            new WebsiteInfo { Subject = "a.example", Check = HealthCheckType.WEBSITE, Status = "Ok", PostQuantumKeyExchange = Result("cloudflare-x25519mlkem768") },
            new WebsiteInfo { Subject = "b.example", Check = HealthCheckType.WEBSITE, Status = "Ok", PostQuantumKeyExchange = Result("github-x25519") }
        });

        Assert.Equal("1 of 2 domains negotiate post-quantum key exchange (X25519MLKEM768)", report.PostQuantum!.Headline);
    }

    [Fact]
    public void Render_CertificateWithoutReadinessAndWebsiteWithIt_ShowsTheWebsiteChip() {
        var certificate = new CertificateInfo { Subject = "a.example", Check = HealthCheckType.CERT, Status = "Ok" };
        var website = new WebsiteInfo { Subject = "a.example", Check = HealthCheckType.WEBSITE, Status = "Ok", PostQuantumKeyExchange = Result("cloudflare-x25519mlkem768") };

        string html = System.Net.WebUtility.HtmlDecode(AssessmentHtmlReport.Render(DomainAssessmentBuilder.Build(new object[] { certificate, website })));

        Assert.Contains("Post-quantum X25519MLKEM768", html);
    }

    private static PostQuantumKeyExchange Result(string recording) {
        byte[] bytes = TestPostQuantumKeyExchange.Recorded(recording);
        return PostQuantumKeyExchange.FromFlights(TlsServerFlight.TryParse(bytes, bytes.Length)!, null);
    }

    private static CertificateInfo Website(string domain, string recording) {
        byte[] bytes = TestPostQuantumKeyExchange.Recorded(recording);
        return new CertificateInfo {
            Subject = domain, Check = HealthCheckType.CERT, Status = "Ok",
            PostQuantumKeyExchange = PostQuantumKeyExchange.FromFlights(TlsServerFlight.TryParse(bytes, bytes.Length)!, null)
        };
    }
}
