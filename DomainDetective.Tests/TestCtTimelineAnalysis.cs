using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Net.Http;
using System.Threading;
using System.Threading.Tasks;

namespace DomainDetective.Tests;

public class TestCtTimelineAnalysis
{
    [Fact]
    public async Task AggregatesCtTimelineAndRecentCertificates()
    {
        var now = DateTimeOffset.UtcNow;
        var entry1 = now.AddDays(-1);
        var entry2 = now.AddDays(-20);
        var entry3 = now.AddDays(-40);
        var entryDup = now.AddDays(-2);

        var json = $@"
[
  {{ ""id"": 1001, ""issuer_name"": ""Issuer A"", ""entry_timestamp"": ""{entry1.ToString("O", CultureInfo.InvariantCulture)}"", ""not_before"": ""{now.AddDays(-10).ToString("O", CultureInfo.InvariantCulture)}"", ""not_after"": ""{now.AddDays(10).ToString("O", CultureInfo.InvariantCulture)}"", ""common_name"": ""example.com"", ""name_value"": ""example.com"" }},
  {{ ""id"": 1002, ""issuer_name"": ""Issuer A"", ""entry_timestamp"": ""{entry2.ToString("O", CultureInfo.InvariantCulture)}"", ""not_before"": ""{now.AddDays(-100).ToString("O", CultureInfo.InvariantCulture)}"", ""not_after"": ""{now.AddDays(-50).ToString("O", CultureInfo.InvariantCulture)}"", ""common_name"": ""example.com"", ""name_value"": ""example.com"" }},
  {{ ""id"": 1003, ""issuer_name"": ""Issuer B"", ""entry_timestamp"": ""{entry3.ToString("O", CultureInfo.InvariantCulture)}"", ""not_before"": ""{now.AddDays(50).ToString("O", CultureInfo.InvariantCulture)}"", ""not_after"": ""{now.AddDays(100).ToString("O", CultureInfo.InvariantCulture)}"", ""common_name"": ""*.example.com"", ""name_value"": ""*.example.com\nexample.com"" }},
  {{ ""id"": 1001, ""issuer_name"": ""Issuer A"", ""entry_timestamp"": ""{entryDup.ToString("O", CultureInfo.InvariantCulture)}"", ""not_before"": ""{now.AddDays(-10).ToString("O", CultureInfo.InvariantCulture)}"", ""not_after"": ""{now.AddDays(10).ToString("O", CultureInfo.InvariantCulture)}"", ""common_name"": ""example.com"", ""name_value"": ""example.com"" }}
]";

        var analysis = new CertificateTransparencyTimelineAnalysis
        {
            CrtShExactUrlTemplate = string.Empty,
            UseCertSpotterFallback = false,
            QueryOverride = (_, _) => Task.FromResult(json)
        };

        await analysis.AnalyzeAsync("example.com", new InternalLogger(), CancellationToken.None);

        Assert.True(analysis.QuerySucceeded);
        Assert.Equal(4, analysis.CertificateObservationCount);
        Assert.Equal(3, analysis.UniqueCertificateCount);
        Assert.Equal(entry3, analysis.FirstSeenUtc);
        Assert.Equal(entry1, analysis.LastSeenUtc);

        Assert.Equal(2, analysis.DistinctIssuerCount);
        Assert.True(analysis.IssuerCounts.TryGetValue("Issuer A", out var issuerACount));
        Assert.Equal(2, issuerACount);
        Assert.True(analysis.IssuerCounts.TryGetValue("Issuer B", out var issuerBCount));
        Assert.Equal(1, issuerBCount);

        Assert.Equal(1, analysis.ActiveCertificateCount);
        Assert.Equal(1, analysis.ExpiredCertificateCount);
        Assert.Equal(1, analysis.NotYetValidCertificateCount);
        Assert.Equal(1, analysis.WildcardCertificateCount);
        Assert.Equal(1, analysis.IssuedLast7Days);
        Assert.Equal(2, analysis.IssuedLast30Days);

        var expectedBuckets = new Dictionary<string, (int Certificates, int Issuers)>(StringComparer.OrdinalIgnoreCase);
        var certRows = new[]
        {
            // Certificate 1001 dates from its earlier duplicate entry.
            new { Issuer = "Issuer A", Entry = entryDup },
            new { Issuer = "Issuer A", Entry = entry2 },
            new { Issuer = "Issuer B", Entry = entry3 }
        };

        foreach (var row in certRows)
        {
            var key = row.Entry.ToString("yyyy-MM", CultureInfo.InvariantCulture);
            if (!expectedBuckets.TryGetValue(key, out var agg))
            {
                agg = (0, 0);
            }
            agg.Certificates++;
            var issuers = certRows
                .Where(r => r.Entry.ToString("yyyy-MM", CultureInfo.InvariantCulture).Equals(key, StringComparison.OrdinalIgnoreCase))
                .Select(r => r.Issuer)
                .Distinct(StringComparer.OrdinalIgnoreCase)
                .Count();
            expectedBuckets[key] = (agg.Certificates, issuers);
        }

        Assert.Equal(expectedBuckets.Count, analysis.Timeline.Count);
        foreach (var kv in expectedBuckets)
        {
            var bucket = analysis.Timeline.Single(b => b.ToString().Equals(kv.Key, StringComparison.OrdinalIgnoreCase));
            Assert.Equal(kv.Value.Certificates, bucket.UniqueCertificates);
            Assert.Equal(kv.Value.Issuers, bucket.DistinctIssuers);
        }

        Assert.Equal(3, analysis.RecentCertificates.Count);
        Assert.Equal("Issuer A", analysis.RecentCertificates[0].IssuerName);
        Assert.Equal(CtCertificateValidityStatus.Active, analysis.RecentCertificates[0].ValidityStatus);
    }

    // crt.sh rows for one real issuance: precertificate 29761450106 and its final certificate 29974950817.
    // crt.sh gives them different ids; they share the issuer and serial number.
    private const string RealPrecertificateRow = @"{""issuer_ca_id"":286236,""issuer_name"":""C=US, O=Google Trust Services, CN=WE1"",""common_name"":""e6.c.lencr.org"",""name_value"":""e6.c.lencr.org"",""id"":29761450106,""not_before"":""2026-10-03T22:43:41"",""not_after"":""2027-01-01T23:43:37"",""serial_number"":""4a053753581caee2134f96e3eb81d281"",""result_count"":2}";
    private const string RealFinalCertificateRow = @"{""issuer_ca_id"":286236,""issuer_name"":""C=US, O=Google Trust Services, CN=WE1"",""common_name"":""e6.c.lencr.org"",""name_value"":""e6.c.lencr.org"",""id"":29974950817,""not_before"":""2026-10-03T22:43:41"",""not_after"":""2027-01-01T23:43:37"",""serial_number"":""4a053753581caee2134f96e3eb81d281"",""result_count"":2}";

    [Fact]
    public async Task CountsPrecertificateAndFinalCertificateAsOneIssuance()
    {
        // Both the subdomain and the exact-name query return the same two rows.
        var json = "[" + RealPrecertificateRow + "," + RealFinalCertificateRow + "]";
        var analysis = new CertificateTransparencyTimelineAnalysis
        {
            UseCertSpotterFallback = false,
            QueryOverride = (_, _) => Task.FromResult(json)
        };

        await analysis.AnalyzeAsync("e6.c.lencr.org", new InternalLogger(), CancellationToken.None);

        Assert.True(analysis.QuerySucceeded);
        Assert.Equal(4, analysis.CertificateObservationCount);
        Assert.Equal(1, analysis.UniqueCertificateCount);
        var issuer = Assert.Single(analysis.IssuerCounts);
        Assert.Equal(1, issuer.Value);
        Assert.Equal(1, analysis.ActiveCertificateCount + analysis.ExpiredCertificateCount + analysis.NotYetValidCertificateCount);
        Assert.Equal(1, Assert.Single(analysis.Timeline).UniqueCertificates);

        var sample = Assert.Single(analysis.RecentCertificates);
        Assert.Equal(new[] { "29761450106", "29974950817" }, sample.EntryIds);
    }

    [Fact]
    public async Task UniqueCertificateCapStillMergesEntriesOfRetainedIssuances()
    {
        // The final certificate arrives first; another issuance between it and its precertificate hits the cap.
        const string otherRow = @"{""issuer_name"":""C=US, O=Example CA, CN=R1"",""common_name"":""www.e6.c.lencr.org"",""id"":1,""not_before"":""2026-10-01T00:00:00"",""not_after"":""2026-12-30T00:00:00"",""serial_number"":""01""}";
        var json = "[" + RealFinalCertificateRow + "," + otherRow + "," + RealPrecertificateRow + "]";
        var analysis = new CertificateTransparencyTimelineAnalysis
        {
            MaxUniqueCertificates = 1,
            UseCertSpotterFallback = false,
            QueryOverride = (_, _) => Task.FromResult(json)
        };

        await analysis.AnalyzeAsync("e6.c.lencr.org", new InternalLogger(), CancellationToken.None);

        Assert.True(analysis.ResultsCapped);
        Assert.Contains(analysis.Assessments, a => a.Code == CtTimelineCodes.ResultsCapped);
        Assert.Equal(6, analysis.CertificateObservationCount);
        Assert.Equal(1, analysis.UniqueCertificateCount);
        var sample = Assert.Single(analysis.RecentCertificates);
        Assert.Equal(new[] { "29974950817", "29761450106" }, sample.EntryIds);
    }

    [Fact]
    public async Task CapsCtRowsAndProducesCappedAssessment()
    {
        var now = DateTimeOffset.UtcNow;
        var json = $@"
[
  {{ ""id"": 1, ""issuer_name"": ""Issuer A"", ""entry_timestamp"": ""{now.AddDays(-1).ToString("O", CultureInfo.InvariantCulture)}"", ""not_before"": ""{now.AddDays(-10).ToString("O", CultureInfo.InvariantCulture)}"", ""not_after"": ""{now.AddDays(10).ToString("O", CultureInfo.InvariantCulture)}"", ""common_name"": ""example.com"", ""name_value"": ""example.com"" }},
  {{ ""id"": 2, ""issuer_name"": ""Issuer B"", ""entry_timestamp"": ""{now.AddDays(-2).ToString("O", CultureInfo.InvariantCulture)}"", ""not_before"": ""{now.AddDays(-10).ToString("O", CultureInfo.InvariantCulture)}"", ""not_after"": ""{now.AddDays(10).ToString("O", CultureInfo.InvariantCulture)}"", ""common_name"": ""example.com"", ""name_value"": ""example.com"" }}
]";

        var analysis = new CertificateTransparencyTimelineAnalysis
        {
            CrtShExactUrlTemplate = string.Empty,
            MaxCtRowsToProcess = 1,
            QueryOverride = (_, _) => Task.FromResult(json)
        };

        await analysis.AnalyzeAsync("example.com", new InternalLogger(), CancellationToken.None);

        Assert.True(analysis.QuerySucceeded);
        Assert.True(analysis.ResultsCapped);
        Assert.Equal(1, analysis.CertificateObservationCount);
        Assert.Contains(analysis.Assessments, a => a.Code == CtTimelineCodes.ResultsCapped);
    }

    [Fact]
    public async Task MarksResultsCappedWhenRowLimitSkipsTheExactNameQuery()
    {
        // The subdomain query fills the row limit exactly, so the exact-name query is never sent.
        var urls = new List<string>();
        var analysis = new CertificateTransparencyTimelineAnalysis
        {
            MaxCtRowsToProcess = 1,
            QueryOverride = (url, _) =>
            {
                urls.Add(url);
                return Task.FromResult("[" + RealFinalCertificateRow + "]");
            }
        };

        await analysis.AnalyzeAsync("e6.c.lencr.org", new InternalLogger(), CancellationToken.None);

        Assert.Single(urls);
        Assert.Equal(1, analysis.CertificateObservationCount);
        Assert.True(analysis.ResultsCapped);
        Assert.Contains(analysis.Assessments, a => a.Code == CtTimelineCodes.ResultsCapped);
    }

    [Fact]
    public async Task FallsBackToCertSpotterWhenCrtShFails()
    {
        var now = DateTimeOffset.UtcNow;
        var certSpotterJson = $@"
[
  {{ ""id"": ""abc-123"", ""dns_names"": [""example.com"", ""www.example.com""], ""not_before"": ""{now.AddDays(-2).ToString("O", CultureInfo.InvariantCulture)}"", ""not_after"": ""{now.AddDays(90).ToString("O", CultureInfo.InvariantCulture)}"", ""revoked"": false,
     ""issuer"": {{ ""friendly_name"": ""Example CA"", ""name"": ""C=US, O=Example CA, CN=Example Issuing CA 1"" }} }}
]";
        string? certSpotterUrl = null;

        var analysis = new CertificateTransparencyTimelineAnalysis
        {
            QueryOverride = (url, _) =>
            {
                if (url.Contains("crt.sh", StringComparison.OrdinalIgnoreCase))
                {
                    throw new HttpRequestException("Simulated crt.sh outage.");
                }

                certSpotterUrl = url;
                return Task.FromResult(certSpotterJson);
            }
        };

        await analysis.AnalyzeAsync("example.com", new InternalLogger(), CancellationToken.None);

        Assert.True(analysis.QuerySucceeded);
        // Cert Spotter has no expired certificates, so the history is incomplete.
        Assert.True(analysis.PartialResults);
        Assert.Equal(1, analysis.CertificateObservationCount);
        Assert.Equal(1, analysis.UniqueCertificateCount);
        Assert.Equal(1, analysis.ActiveCertificateCount);
        // CertSpotter leaves the issuer out unless asked; without it every series would read as issuer unknown.
        Assert.Contains("expand=issuer", certSpotterUrl);
        Assert.Equal(1, analysis.DistinctIssuerCount);
        Assert.Equal("Example CA", Assert.Single(analysis.RenewalSeries).Issuer);
        Assert.Single(analysis.RecentCertificates);
        Assert.Equal("example.com", analysis.RecentCertificates[0].CommonName);
        Assert.DoesNotContain(analysis.Assessments, a => a.Code == CtTimelineCodes.QueryFailed);
    }

    [Fact]
    public async Task FallsBackToCertSpotterWhenPrimaryPayloadIsMalformed()
    {
        var now = DateTimeOffset.UtcNow;
        var certSpotterJson = $@"
[
  {{ ""id"": ""abc-456"", ""dns_names"": [""example.com""], ""not_before"": ""{now.AddDays(-5).ToString("O", CultureInfo.InvariantCulture)}"", ""not_after"": ""{now.AddDays(120).ToString("O", CultureInfo.InvariantCulture)}"", ""revoked"": false }}
]";

        var analysis = new CertificateTransparencyTimelineAnalysis
        {
            QueryOverride = (url, _) =>
            {
                if (url.Contains("crt.sh", StringComparison.OrdinalIgnoreCase))
                {
                    return Task.FromResult(@"{ ""status"": ""rate_limited"" }");
                }

                return Task.FromResult(certSpotterJson);
            }
        };

        await analysis.AnalyzeAsync("example.com", new InternalLogger(), CancellationToken.None);

        Assert.True(analysis.QuerySucceeded);
        Assert.Equal(1, analysis.CertificateObservationCount);
        Assert.Single(analysis.RecentCertificates);
    }

    [Fact]
    public async Task TrimmingTheDisplayedMonthsLeavesTheHistoryComplete()
    {
        var now = DateTimeOffset.UtcNow;
        string Row(int id, DateTimeOffset entry) =>
            $@"{{ ""id"": {id}, ""issuer_name"": ""Issuer A"", ""entry_timestamp"": ""{entry.ToString("O", CultureInfo.InvariantCulture)}"", ""not_before"": ""{entry.ToString("O", CultureInfo.InvariantCulture)}"", ""not_after"": ""{entry.AddDays(90).ToString("O", CultureInfo.InvariantCulture)}"", ""common_name"": ""example.com"", ""name_value"": ""example.com"" }}";
        string json = "[" + Row(1, now.AddDays(-5)) + "," + Row(2, now.AddDays(-70)) + "," + Row(3, now.AddDays(-140)) + "]";

        var analysis = new CertificateTransparencyTimelineAnalysis
        {
            CrtShExactUrlTemplate = string.Empty,
            MaxTimelineBuckets = 1,
            QueryOverride = (_, _) => Task.FromResult(json)
        };

        await analysis.AnalyzeAsync("example.com", new InternalLogger(), CancellationToken.None);

        Assert.Single(analysis.Timeline);
        Assert.True(analysis.TimelineTruncated);
        Assert.False(analysis.ResultsCapped);
        Assert.Equal(3, analysis.UniqueCertificateCount);
        Assert.Equal(1, analysis.IssuedLast30Days);
    }

    private static string CrtShRow(DateTimeOffset start, int days) =>
        FormattableString.Invariant($@"[{{ ""id"": 1, ""issuer_name"": ""C=US, O=Example CA, CN=R1"", ""serial_number"": ""0a"", ""not_before"": ""{start:yyyy-MM-ddTHH:mm:ss}"", ""not_after"": ""{start.AddDays(days):yyyy-MM-ddTHH:mm:ss}"", ""common_name"": ""example.com"", ""name_value"": ""example.com"" }}]");

    private static string CertSpotterRow(int id, DateTimeOffset start, int days, string name = "example.com", string issuer = "C=US, O=Example CA, CN=R1") =>
        FormattableString.Invariant($@"{{ ""id"": ""{id}"", ""tbs_sha256"": ""{id:x64}"", ""dns_names"": [""{name}"", ""www.example.com""], ""issuer"": {{ ""name"": ""{issuer}"" }}, ""not_before"": ""{start:yyyy-MM-ddTHH:mm:ssZ}"", ""not_after"": ""{start.AddDays(days):yyyy-MM-ddTHH:mm:ssZ}"" }}");

    private static CertificateTransparencyTimelineAnalysis TwoSources(string crtSh, Func<string, string> certSpotter) => new()
    {
        QueryOverride = (url, _) => Task.FromResult(url.Contains("crt.sh", StringComparison.Ordinal) ? crtSh : certSpotter(url))
    };

    // One page, then the empty one that ends the list.
    private static Func<string, string> OnePage(params string[] rows) => url => url.Contains("&after=", StringComparison.Ordinal) ? "[]" : "[" + string.Join(",", rows) + "]";

    [Fact]
    public async Task CertificatesMissingFromCrtShAreAddedOnce()
    {
        var now = DateTimeOffset.UtcNow;
        // Both sources list the first certificate; only Cert Spotter has the renewal.
        var analysis = TwoSources(CrtShRow(now.AddDays(-80), 90), OnePage(CertSpotterRow(7, now.AddDays(-80), 90), CertSpotterRow(8, now.AddDays(-3), 90)));
        await analysis.AnalyzeAsync("example.com");

        Assert.Equal((2, 2, 1), (analysis.UniqueCertificateCount, analysis.ActiveCertificateCount, analysis.IssuedLast7Days));
        Assert.Equal("crt.sh", analysis.Source);
        Assert.Null(analysis.CurrentCertificatesFailureReason);
        // The shared certificate keeps the crt.sh entry.
        Assert.Equal(new[] { "1" }, analysis.RecentCertificates[1].EntryIds);
    }

    [Theory]
    [InlineData(true, AssessmentSeverity.Warning)]
    [InlineData(false, AssessmentSeverity.Info)]
    public async Task NoActiveCertificatesIsAWarningOnlyWhenBothSourcesAgree(bool answers, AssessmentSeverity expected)
    {
        var analysis = TwoSources(CrtShRow(DateTimeOffset.UtcNow.AddDays(-200), 90), _ => answers ? "[]" : throw new HttpRequestException("429"));
        await analysis.AnalyzeAsync("example.com");

        Assert.True(analysis.QuerySucceeded);
        Assert.Equal(expected, Assert.Single(analysis.Assessments, static a => a.Code == CtTimelineCodes.NoActiveCertificates).Severity);
        Assert.Equal(answers, analysis.CurrentCertificatesFailureReason == null);
    }

    [Fact]
    public async Task CertSpotterIsReadPastItsFirstPage()
    {
        var start = DateTimeOffset.UtcNow.AddDays(-3);
        var analysis = TwoSources("[]", url => url.EndsWith("&after=1", StringComparison.Ordinal) ? "[" + CertSpotterRow(2, start, 90) + "]"
            : url.EndsWith("&after=2", StringComparison.Ordinal) ? "[]"
            : "[" + CertSpotterRow(1, start, 90) + "]");
        await analysis.AnalyzeAsync("example.com");

        Assert.Equal((2, "certspotter"), (analysis.UniqueCertificateCount, analysis.Source));
        Assert.Null(analysis.CurrentCertificatesFailureReason);
    }

    [Fact]
    public async Task ACertificateFromAnotherIssuerIsNotTakenForTheKnownOne()
    {
        var start = DateTimeOffset.UtcNow.AddDays(-3);
        var analysis = TwoSources(CrtShRow(start, 90), OnePage(CertSpotterRow(7, start, 90, issuer: "C=US, O=DigiCert Inc, CN=DigiCert TLS RSA SHA256 2020 CA1")));
        analysis.ExpectedIssuers.Add("Example CA");
        await analysis.AnalyzeAsync("example.com");

        Assert.Equal("DigiCert", Assert.Single(analysis.UnexpectedCertificates).Issuer);
    }

    [Theory]
    [InlineData(2, 100)] // The rows of crt.sh reach the limit before Cert Spotter is asked.
    [InlineData(3, 100)] // The limit falls exactly at the end of the first page.
    [InlineData(100, 1)] // No room for a certificate crt.sh does not list.
    public async Task ALimitThatLeavesOutCurrentCertificatesIsReported(int maxRows, int maxCertificates)
    {
        var now = DateTimeOffset.UtcNow;
        var analysis = TwoSources(CrtShRow(now.AddDays(-200), 90), OnePage(CertSpotterRow(7, now.AddDays(-100), 90)));
        analysis.MaxCtRowsToProcess = maxRows;
        analysis.MaxUniqueCertificates = maxCertificates;
        await analysis.AnalyzeAsync("example.com");

        Assert.True(analysis.ResultsCapped);
        Assert.NotNull(analysis.CurrentCertificatesFailureReason);
        Assert.Equal(AssessmentSeverity.Info, Assert.Single(analysis.Assessments, static a => a.Code == CtTimelineCodes.NoActiveCertificates).Severity);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task ACertSpotterListThatDoesNotEndIsIncomplete(bool newPages)
    {
        int page = 0;
        var analysis = TwoSources("[]", _ => "[" + CertSpotterRow(newPages ? ++page : 1, DateTimeOffset.UtcNow.AddDays(-3), 90) + "]");
        await analysis.AnalyzeAsync("example.com");

        Assert.True(newPages ? analysis.ResultsCapped : analysis.PartialResults);
        Assert.NotNull(analysis.CurrentCertificatesFailureReason);
    }
}
