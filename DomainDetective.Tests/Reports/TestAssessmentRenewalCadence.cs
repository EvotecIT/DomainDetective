using System;
using System.Collections.Generic;
using System.Linq;
using DomainDetective.Reports;
using DomainDetective.Reports.Html;
using DomainDetective.Views;

namespace DomainDetective.Tests.Reports;

public class TestAssessmentRenewalCadence {
    private static readonly DateTimeOffset Now = new(2026, 12, 8, 0, 0, 0, TimeSpan.Zero);

    [Fact]
    public void Build_SeveralDomains_SummarizesManualSeriesByIssuer() {
        object[] views = {
            Timeline("contoso.example",
                Series("www.contoso.example", "contoso.example", "O=DigiCert Inc", 365, 397, 4),
                Series("shop.contoso.example", "contoso.example", "O=Let's Encrypt", 60, 90, 6)),
            Timeline("fabrikam.example",
                Series("portal.fabrikam.example", "fabrikam.example", "O=DigiCert Inc", 360, 397, 4),
                Series("new.fabrikam.example", "fabrikam.example", "O=Let's Encrypt", 0, 90, 1)),
            Timeline("tailspin.example")
        };

        DomainAssessmentReport report = DomainAssessmentBuilder.Build(views, new DomainAssessmentOptions { GeneratedAtUtc = Now });
        string html = System.Net.WebUtility.HtmlDecode(AssessmentHtmlReport.Render(report));

        CertificateRenewalSummary renewal = report.RenewalCadence!;
        Assert.Equal((4, 2, 1, 1), (renewal.Total, renewal.Manual, renewal.Automated, renewal.InsufficientHistory));
        Assert.Contains("2 of 4 certificate series are renewed by hand", html);
        Assert.Contains("2 series renewed by hand · needs at least 4 renewals a year each from 2027-03-15 (100-day limit)", html);
        var manual = new AssessmentHtmlReader(AssessmentHtmlReport.Render(report)).Document.DocumentElement.TextContent;
        Assert.Contains("every 365 days", manual);
        Assert.Contains("2027-12-30", manual);
        // 397-day certificates already need a 200-day replacement, so there is no later deadline.
        Assert.Contains("Automate these renewals now", html);
        // Each domain's CT card lists its series as compact rows.
        Assert.Contains("Renewed every 60 days, 30 days before expiry", html);

        // A yearly certificate renewed by hand next lands under the 100-day limit, so it needs attention next to the
        // other certificate checks; the domain without one has nothing to grade.
        CheckAssessment contoso = CtCheck(report, "contoso.example");
        Assert.Equal((CheckOutcome.Warning, AnalysisArea.Web), (contoso.Outcome, contoso.Area));
        Assert.Equal(CheckOutcome.Info, CtCheck(report, "tailspin.example").Outcome);
        Assert.Equal("2 of 3 domains have warnings only and 1 has no check that could be graded.", AssessmentReportWording.ReportVerdict(report, 0, 2));
        Assert.Contains(contoso, AssessmentReportWording.FixOrder(report.Domains.SelectMany(static d => d.Checks)));
        // The action is named for what to fix and says the lifetime schedule only once, in the renewal panel.
        Assert.Equal("Certificates renewed by hand", AssessmentReportWording.DoFirstTitle(contoso));
        Assert.Equal("1 of 2 certificate series are renewed by hand: www.contoso.example. From 2027-03-15 each needs at least 4 renewals a year.",
            AssessmentReportWording.DoFirstMessage(contoso));
        Assert.Single(System.Text.RegularExpressions.Regex.Matches(html, "Public TLS certificates now last at most 200 days"));
    }

    [Fact]
    public void Json_RoundTrip_KeepsTheRenewalSummary() {
        object[] views = { Timeline("contoso.example", Series("www.contoso.example", "contoso.example", "O=DigiCert Inc", 365, 397, 4)) };
        DomainAssessmentReport report = DomainAssessmentBuilder.Build(views, new DomainAssessmentOptions { GeneratedAtUtc = Now });

        CertificateRenewalSummary copy = DomainAssessmentJson.Deserialize(DomainAssessmentJson.Serialize(report))!.RenewalCadence!;

        Assert.Equal((1, 1, "DigiCert", 100), (copy.Total, copy.Manual, Assert.Single(copy.ByIssuer).Name, copy.NextStep!.MaximumValidityDays));
        Assert.Equal(report.RenewalCadence!.Headline, copy.Headline);
    }

    [Fact]
    public void Build_ManualSeriesExpiringBeforeTheNextStep_IsReportedForInformation() {
        // Renewed after each 90-day certificate lapsed: by hand, but the current one expires before 2027-03-15.
        object[] views = { Timeline("contoso.example", Series("www.contoso.example", "contoso.example", "O=Let's Encrypt", 97, 90, 5)) };

        DomainAssessmentReport report = DomainAssessmentBuilder.Build(views, new DomainAssessmentOptions { GeneratedAtUtc = Now });

        CheckAssessment check = CtCheck(report, "contoso.example");
        Assert.Equal(CertificateRenewalCadence.Manual, Assert.Single(report.RenewalCadence!.ManualSeries).Cadence);
        Assert.Equal(AssessmentSeverity.Info, Assert.Single(check.Findings, static f => f.Code == "CTTL.ManualRenewal").Severity);
        Assert.Equal(CheckOutcome.Info, check.Outcome);
    }

    [Fact]
    public void Build_ManyManualSeries_NamesTheSoonestExpiriesAndCountsTheRest() {
        var views = Enumerable.Range(1, 15)
            .Select(index => (object)Timeline($"d{index:00}.example", Series($"www.d{index:00}.example", $"d{index:00}.example", "O=DigiCert Inc", 365 - index, 397, 4)))
            .ToArray();

        string html = System.Net.WebUtility.HtmlDecode(AssessmentHtmlReport.Render(DomainAssessmentBuilder.Build(views, new DomainAssessmentOptions { GeneratedAtUtc = Now })));

        Assert.Contains("15 of 15 certificate series are renewed by hand", html);
        Assert.Contains("and 5 more", html);
        Assert.Contains("and 5 more domains", html);
    }

    private static CtTimelineInfo Timeline(string domain, params IEnumerable<CertificateIssuance>[] series) {
        var analysis = new CertificateTransparencyTimelineAnalysis {
            RenewalSeries = CertificateRenewalCadenceAnalyzer.Analyze(series.SelectMany(static s => s), Now)
        };
        if (CertificateTransparencyTimelineAnalysis.ManualRenewalAssessment(analysis.RenewalSeries, domain, Now) is { } manual) analysis.Assessments.Add(manual);
        CtTimelineInfo view = Converters.Convert(analysis);
        view.Subject = domain;
        view.QuerySucceeded = true;
        return view;
    }

    private static CheckAssessment CtCheck(DomainAssessmentReport report, string domain)
        => report.Domains.Single(d => d.Domain == domain).Checks.Single(static c => c.Check == HealthCheckType.CTTIMELINE);

    private static IEnumerable<CertificateIssuance> Series(string name, string domain, string issuer, int intervalDays, int validityDays, int count)
        => Enumerable.Range(0, count).Select(index => new CertificateIssuance {
            Name = name, Domain = domain, Issuer = issuer,
            NotBeforeUtc = Now.AddDays(-10 - index * intervalDays),
            NotAfterUtc = Now.AddDays(-10 - index * intervalDays + validityDays)
        }).ToList();
}
