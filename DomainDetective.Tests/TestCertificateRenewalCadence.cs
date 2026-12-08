using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;

namespace DomainDetective.Tests;

public class TestCertificateRenewalCadence
{
    private static readonly DateTimeOffset Now = new(2026, 12, 8, 0, 0, 0, TimeSpan.Zero);

    // Synthetic CT histories, newest issuance first offset by the given days before Now.
    // Each entry: (days before Now the certificate was issued, validity in days).
    public static IEnumerable<object[]> Histories()
    {
        // ACME on 90-day certificates, renewed every 60 days.
        yield return new object[] { "acme", Series(60, 90, 8), CertificateRenewalCadence.Automated };
        // ACME on 200-day certificates, renewed at two thirds of the lifetime.
        yield return new object[] { "acme-long", Series(133, 200, 4), CertificateRenewalCadence.Automated };
        // One-year certificates renewed by hand about once a year, a couple of weeks before expiry.
        yield return new object[] { "yearly", Series(380, 397, 4), CertificateRenewalCadence.Manual };
        // 200-day certificates renewed by hand a few days before expiry.
        yield return new object[] { "near-expiry", Series(195, 200, 4), CertificateRenewalCadence.Manual };
        yield return new object[] { "irregular", new[] { (10, 90), (40, 90), (240, 397), (330, 397), (700, 397) }, CertificateRenewalCadence.Irregular };
        yield return new object[] { "new", new[] { (20, 90), (80, 90) }, CertificateRenewalCadence.InsufficientHistory };
    }

    [Theory]
    [MemberData(nameof(Histories))]
    public void Analyze_SyntheticHistory_ClassifiesCadence(string name, (int IssuedDaysAgo, int ValidityDays)[] history, CertificateRenewalCadence expected)
    {
        var series = Assert.Single(CertificateRenewalCadenceAnalyzer.Analyze(Issuances(name + ".example.com", "C=US, O=Example CA, CN=Example CA R1", history), Now));

        Assert.Equal(expected, series.Cadence);
        Assert.False(string.IsNullOrWhiteSpace(series.Reason));
    }

    [Fact]
    public void Analyze_ManualYearlySeries_ReportsIntervalsAndNextStep()
    {
        var series = Assert.Single(CertificateRenewalCadenceAnalyzer.Analyze(Issuances("portal.example.com", "C=US, O=DigiCert Inc, CN=DigiCert G2 TLS RSA SHA256 2020 CA1", Series(365, 397, 4)), Now));

        Assert.Equal(CertificateRenewalCadence.Manual, series.Cadence);
        Assert.Equal(365, series.MedianIntervalDays);
        Assert.Equal(365, series.LastIntervalDays);
        Assert.Equal(397, series.MedianValidityDays);
        Assert.Equal(32, series.MedianDaysBeforeExpiry);
        Assert.Equal("DigiCert", series.Issuer);
        Assert.Equal("Renewed every 365 days, 32 days before expiry", series.Reason);
        Assert.Equal(new DateTime(2027, 3, 15, 0, 0, 0, DateTimeKind.Utc), series.NextStep!.EffectiveUtc);
        Assert.Equal(100, series.NextStep.MaximumValidityDays);
        Assert.Equal(4, series.RenewalsPerYearAtNextStep);
    }

    [Fact]
    public void Analyze_AcmeIssuerRenewedByHandAfterExpiry_IsManual()
    {
        // The issuer is a CA known for ACME, but these 90-day certificates are renewed only after they lapse.
        var series = Assert.Single(CertificateRenewalCadenceAnalyzer.Analyze(Issuances("shop.example.com", "C=US, O=Let's Encrypt, CN=R11", Series(97, 90, 5)), Now));

        Assert.Equal(CertificateRenewalCadence.Manual, series.Cadence);
        Assert.Equal(4, series.LapsedRenewals);
        Assert.Contains("after the previous certificate expired", series.Reason, StringComparison.Ordinal);
    }

    [Fact]
    public void Analyze_CertificatesIssuedTogether_CountAsOneRenewal()
    {
        // An RSA and an ECDSA certificate issued the same day at every renewal.
        var history = Series(60, 90, 4).SelectMany(entry => new[] { entry, entry }).ToArray();

        var series = Assert.Single(CertificateRenewalCadenceAnalyzer.Analyze(Issuances("api.example.com", "O=Example CA", history), Now));

        Assert.Equal(8, series.CertificateCount);
        Assert.Equal(4, series.RenewalCount);
        Assert.Equal(CertificateRenewalCadence.Automated, series.Cadence);
    }

    [Fact]
    public void Analyze_SeriesWhoseNewestCertificateExpiredLongAgo_IsLeftOut()
    {
        var retired = Issuances("old.example.com", "O=Example CA", new[] { (500, 90), (560, 90), (620, 90) });

        Assert.Empty(CertificateRenewalCadenceAnalyzer.Analyze(retired, Now));
    }

    [Fact]
    public void Analyze_ShorterReplacement_ReportsTheNewestExpiryAndWhetherTheNextMustBeShorter()
    {
        // A 397-day certificate replaced after 60 days by a 90-day one: the older one outlasts the newest.
        var series = Assert.Single(CertificateRenewalCadenceAnalyzer.Analyze(Issuances("www.example.com", "C=US, O=DigiCert Inc, CN=CA", new[] { (40, 90), (100, 397) }), Now));
        Assert.Equal(Now.AddDays(50), series.NextExpiryUtc);
        // 90 days fits every limit until 2029, so the next certificate need not be shorter.
        Assert.False(series.NextRenewalUnderShorterLimit(Now));

        // A 200-day certificate expiring in June 2027, checked after the 100-day limit took effect: the next step is
        // 2029, but its replacement is already limited to 100 days.
        var yearly = Assert.Single(CertificateRenewalCadenceAnalyzer.Analyze(Issuances("www.example.com", "C=US, O=DigiCert Inc, CN=CA", Series(190, 200, 4)),
            new DateTimeOffset(2027, 4, 1, 0, 0, 0, TimeSpan.Zero)));
        Assert.Equal((CertificateRenewalCadence.Manual, 2029), (yearly.Cadence, yearly.NextStep!.EffectiveUtc.Year));
        // The guidance names the limit already in effect, not the 2029 step.
        var april = new DateTimeOffset(2027, 4, 1, 0, 0, 0, TimeSpan.Zero);
        Assert.StartsWith("Automate these renewals now:", CertificateRenewalSummary.Summarize(new[] { yearly }, april).OwnerAction, StringComparison.Ordinal);
        Assert.EndsWith("Their next certificates last at most 100 days, so each needs at least 4 renewals a year.",
            CertificateTransparencyTimelineAnalysis.ManualRenewalAssessment(new[] { yearly }, "example.com", april)!.Message, StringComparison.Ordinal);
        Assert.True(yearly.NextRenewalUnderShorterLimit(april));

        // Expired on 2027-03-10 and still listed on 2027-04-01: its replacement faces the 100-day limit, not the 200 at expiry.
        var lapsed = Assert.Single(CertificateRenewalCadenceAnalyzer.Analyze(Issuances("www.example.com", "C=US, O=DigiCert Inc, CN=CA",
            new[] { (108, 200), (298, 200), (488, 200), (678, 200) }), april));
        Assert.Equal((CertificateRenewalCadence.Manual, new DateTimeOffset(2027, 3, 10, 0, 0, 0, TimeSpan.Zero)), (lapsed.Cadence, lapsed.NextExpiryUtc));
        Assert.True(lapsed.NextRenewalUnderShorterLimit(april));
        Assert.Equal(AssessmentSeverity.Warning, CertificateTransparencyTimelineAnalysis.ManualRenewalAssessment(new[] { lapsed }, "example.com", april)!.Severity);
    }

    [Fact]
    public void Analyze_CertificatesIssuedDaysApart_KeepTheirOwnValidity()
    {
        // Each renewal is two 200-day certificates issued two days apart: still a 200-day certificate, not 202.
        var history = Series(195, 200, 3).SelectMany(static entry => new[] { entry, (entry.IssuedDaysAgo + 2, entry.ValidityDays) });
        var series = Assert.Single(CertificateRenewalCadenceAnalyzer.Analyze(Issuances("www.example.com", "O=Example CA", history), Now));

        Assert.Equal((3, 200.0), (series.RenewalCount, series.LastValidityDays));
    }

    [Fact]
    public void Guidance_LimitAlreadyShorterToday_SaysNowAndNamesTodaysLimit()
    {
        // A 397-day certificate issued before 2026-03-15 and still valid: today's 200-day limit already applies to its replacement.
        var longLived = Assert.Single(CertificateRenewalCadenceAnalyzer.Analyze(Issuances("www.example.com", "O=DigiCert Inc", Series(365, 397, 4).Select(static e => (e.IssuedDaysAgo + 270, e.ValidityDays))), Now));
        Assert.StartsWith("Automate these renewals now:", CertificateRenewalSummary.Summarize(new[] { longLived }, Now).OwnerAction, StringComparison.Ordinal);

        // Checked on 2027-04-01, a series whose certificate expired on 2027-03-10 is replaced under today's 100-day limit.
        var april = new DateTimeOffset(2027, 4, 1, 0, 0, 0, TimeSpan.Zero);
        var lapsed = new CertificateRenewalSeries { NextExpiryUtc = new DateTimeOffset(2027, 3, 10, 0, 0, 0, TimeSpan.Zero) };
        Assert.Equal(100, CertificateLifetimeSchedule.ForReplacements(new[] { lapsed }, april)!.MaximumValidityDays);
    }

    [Fact]
    public void View_SeriesUnderADomain_UsesTheDomainAsSubject()
    {
        var series = Assert.Single(CertificateRenewalCadenceAnalyzer.Analyze(Issuances("www.example.com", "O=Example CA", Series(60, 90, 6), "example.com"), Now));

        Assert.Equal("example.com", DomainDetective.Views.CertificateRenewalInfo.From(series).Subject);
    }

    [Fact]
    public void Summarize_IssuerAsDisplayNameOrDistinguishedName_GroupsOnce()
    {
        var series = CertificateRenewalCadenceAnalyzer.Analyze(
            Issuances("a.example.com", "C=BE, O=GlobalSign nv-sa, CN=GlobalSign GCC R3 DV TLS CA 2020", Series(365, 397, 4))
                .Concat(Issuances("b.example.com", "GlobalSign nv-sa", Series(365, 397, 4)))
                .Concat(Issuances("c.example.com", "CN=GlobalSign nv-sa", Series(365, 397, 4)))
                .Concat(Issuances("d.example.com", "CN=\"GlobalSign nv-sa\"", Series(365, 397, 4))), Now);

        Assert.Equal("GlobalSign", Assert.Single(CertificateRenewalSummary.Summarize(series, Now).ByIssuer).Name);
    }

    [Fact]
    public void Analyze_StricterOptions_ChangeTheVerdict()
    {
        var history = Issuances("app.example.com", "O=Example CA", Series(120, 200, 4));

        Assert.Equal(CertificateRenewalCadence.Automated, Assert.Single(CertificateRenewalCadenceAnalyzer.Analyze(history, Now)).Cadence);
        var strict = new CertificateRenewalCadenceOptions { AutomatedMaximumIntervalDays = 90, AutomatedMinimumLeadFraction = 0.5 };
        Assert.Equal(CertificateRenewalCadence.Irregular, Assert.Single(CertificateRenewalCadenceAnalyzer.Analyze(history, Now, strict)).Cadence);
    }

    [Theory]
    [InlineData("2026-03-14", 398, "2026-03-15", 200)]
    [InlineData("2026-12-08", 200, "2027-03-15", 100)]
    [InlineData("2027-03-15", 100, "2029-03-15", 47)]
    [InlineData("2029-03-15", 47, null, 0)]
    public void Schedule_At_FollowsBaselineRequirements(string date, int currentDays, string? nextDate, int nextDays)
    {
        var when = DateTimeOffset.Parse(date, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal);

        Assert.Equal(currentDays, CertificateLifetimeSchedule.At(when).MaximumValidityDays);
        var next = CertificateLifetimeSchedule.Next(when);
        Assert.Equal(nextDate, next?.EffectiveText);
        Assert.Equal(nextDays, next?.MaximumValidityDays ?? 0);
    }

    [Fact]
    public void Summarize_MultiDomainRun_LeadsWithManualCountAndGroups()
    {
        var issuances = Issuances("www.contoso.example", "O=DigiCert Inc", Series(365, 397, 4), "contoso.example")
            .Concat(Issuances("mail.contoso.example", "O=Sectigo Limited", Series(360, 397, 4), "contoso.example"))
            .Concat(Issuances("www.fabrikam.example", "O=DigiCert Inc", Series(362, 397, 4), "fabrikam.example"))
            .Concat(Issuances("api.fabrikam.example", "O=Let's Encrypt", Series(60, 90, 6), "fabrikam.example"))
            .Concat(Issuances("new.fabrikam.example", "O=Let's Encrypt", new[] { (10, 90) }, "fabrikam.example"));

        var summary = CertificateRenewalSummary.Summarize(CertificateRenewalCadenceAnalyzer.Analyze(issuances, Now), Now);

        Assert.Equal("3 of 5 certificate series are renewed by hand", summary.Headline);
        Assert.Equal(new[] { "DigiCert", "Sectigo" }, summary.ByIssuer.Select(group => group.Name));
        Assert.Equal(2, summary.ByIssuer[0].Series.Count);
        Assert.Equal(new[] { "contoso.example", "fabrikam.example" }, summary.ByDomain.Select(group => group.Name));
        Assert.Equal(1, summary.Automated);
        Assert.Equal(1, summary.InsufficientHistory);
        Assert.Equal(100, summary.NextStep!.MaximumValidityDays);
        Assert.Equal("Public TLS certificates now last at most 200 days. From 2027-03-15 the limit is 100 days (at least 4 renewals a year), from 2029-03-15 47 days (at least 8).", summary.Impact);
        Assert.All(summary.Series.Take(3), series => Assert.Equal(CertificateRenewalCadence.Manual, series.Cadence));
    }

    [Fact]
    public async Task CtTimeline_ManualSeries_RaisesWarningAndKeepsSeries()
    {
        var now = DateTimeOffset.UtcNow;
        var rows = new List<string>();
        int id = 1;
        foreach (var (daysAgo, validity) in Series(365, 397, 4))
        {
            rows.Add(Row(id++, "C=US, O=DigiCert Inc, CN=DigiCert TLS RSA SHA256 2020 CA1", "portal.example.com", now.AddDays(-daysAgo), validity));
        }
        foreach (var (daysAgo, validity) in Series(60, 90, 6))
        {
            rows.Add(Row(id++, "C=US, O=Let's Encrypt, CN=R11", "api.example.com", now.AddDays(-daysAgo), validity));
        }
        var analysis = new CertificateTransparencyTimelineAnalysis
        {
            CrtShExactUrlTemplate = string.Empty,
            QueryOverride = (_, _) => Task.FromResult("[" + string.Join(",", rows) + "]")
        };

        await analysis.AnalyzeAsync("example.com", new InternalLogger(), CancellationToken.None);

        Assert.Equal(2, analysis.RenewalSeries.Count);
        Assert.Equal(CertificateRenewalCadence.Manual, analysis.RenewalSeries.Single(series => series.Name == "portal.example.com").Cadence);
        Assert.Equal(CertificateRenewalCadence.Automated, analysis.RenewalSeries.Single(series => series.Name == "api.example.com").Cadence);
        var warning = Assert.Single(analysis.Assessments, assessment => assessment.Code == "CTTL.ManualRenewal");
        Assert.StartsWith("1 of 2 certificate series are renewed by hand: portal.example.com.", warning.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task CtTimeline_CertificateSharedWithAnotherDomain_IsNamedByTheNameUnderTheDomain()
    {
        var now = DateTimeOffset.UtcNow;
        var rows = Series(60, 90, 4).Select((entry, index) =>
            Row(index + 1, "C=US, O=Let's Encrypt, CN=R11", "new.other.example", now.AddDays(-entry.IssuedDaysAgo), entry.ValidityDays, @"new.other.example\nwww.example.com"));
        var analysis = new CertificateTransparencyTimelineAnalysis
        {
            CrtShExactUrlTemplate = string.Empty,
            QueryOverride = (_, _) => Task.FromResult("[" + string.Join(",", rows) + "]")
        };

        await analysis.AnalyzeAsync("example.com", new InternalLogger(), CancellationToken.None);

        Assert.Equal("www.example.com", Assert.Single(analysis.RenewalSeries).Name);
    }

    // count issuances, the newest issued 10 days ago, then one every intervalDays before it.
    private static (int IssuedDaysAgo, int ValidityDays)[] Series(int intervalDays, int validityDays, int count)
        => Enumerable.Range(0, count).Select(index => (10 + index * intervalDays, validityDays)).ToArray();

    private static IEnumerable<CertificateIssuance> Issuances(string name, string issuer, IEnumerable<(int IssuedDaysAgo, int ValidityDays)> history, string? domain = null)
        => history.Select(entry => new CertificateIssuance
        {
            Name = name,
            Issuer = issuer,
            Domain = domain,
            NotBeforeUtc = Now.AddDays(-entry.IssuedDaysAgo),
            NotAfterUtc = Now.AddDays(-entry.IssuedDaysAgo + entry.ValidityDays)
        });

    private static string Row(int id, string issuer, string name, DateTimeOffset notBefore, int validityDays, string? nameValue = null)
    {
        string O(DateTimeOffset value) => value.ToString("O", CultureInfo.InvariantCulture);
        return $@"{{ ""id"": {id}, ""issuer_name"": ""{issuer}"", ""entry_timestamp"": ""{O(notBefore)}"", ""not_before"": ""{O(notBefore)}"", ""not_after"": ""{O(notBefore.AddDays(validityDays))}"", ""common_name"": ""{name}"", ""name_value"": ""{nameValue ?? name}"", ""serial_number"": ""{id:X4}"" }}";
    }
}
