using DomainDetective.IpIntelligence;
using DomainDetective.Providers.Hosting;
using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.IO.Compression;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Text;
using System.Threading.Tasks;

namespace DomainDetective.Tests;

public class TestIpDatasetUpdates {
    private static byte[] Gzip(string text) {
        using var buffer = new MemoryStream();
        using (var gzip = new GZipStream(buffer, CompressionMode.Compress)) {
            byte[] bytes = Encoding.UTF8.GetBytes(text);
            gzip.Write(bytes, 0, bytes.Length);
        }
        return buffer.ToArray();
    }

    private static string TempFolder() => Path.Combine(Path.GetTempPath(), "dd-datasets-" + Guid.NewGuid().ToString("N"));

    [Fact]
    public async Task DbIpFallsBackToLastMonthAndThenOnlyChecksForTheNewRelease() {
        string thisMonth = DateTimeOffset.UtcNow.ToString("yyyy-MM", CultureInfo.InvariantCulture);
        string lastMonth = DateTimeOffset.UtcNow.AddMonths(-1).ToString("yyyy-MM", CultureInfo.InvariantCulture);
        var requested = new List<string>();
        var handler = new HttpStubMessageHandler((request, _) => {
            string url = request.RequestUri!.ToString();
            requested.Add(url);
            return url.EndsWith("-" + lastMonth + ".csv.gz", StringComparison.Ordinal)
                ? new HttpResponseMessage(HttpStatusCode.OK) { Content = new ByteArrayContent(Gzip("192.0.2.0,192.0.2.255,PL\n")) }
                : new HttpResponseMessage(HttpStatusCode.NotFound);
        });
        string folder = TempFolder();
        var options = new IpDatasetUpdateOptions { HttpClient = new HttpClient(handler) };
        try {
            IpDatasetUpdateResult first = await IpDatasets.UpdateAsync(IpDatasetKind.DbIpLiteCountry, folder, options);
            IpDatasetUpdateResult second = await IpDatasets.UpdateAsync(IpDatasetKind.DbIpLiteCountry, folder, options);

            Assert.Equal(new[] {
                $"https://download.db-ip.com/free/dbip-country-lite-{thisMonth}.csv.gz",
                $"https://download.db-ip.com/free/dbip-country-lite-{lastMonth}.csv.gz",
                $"https://download.db-ip.com/free/dbip-country-lite-{thisMonth}.csv.gz"
            }, requested);
            Assert.True(first.Updated);
            Assert.Equal("PL", first.Dataset!.Lookup(IPAddress.Parse("192.0.2.1"))!.CountryCode);
            Assert.Equal((lastMonth, 1), (first.Manifest.Version, first.Manifest.RangeCount));
            Assert.Equal("PL", IpDatasets.Load(IpDatasetKind.DbIpLiteCountry, folder).Lookup(IPAddress.Parse("192.0.2.1"))!.CountryCode);
            // This month is still missing and last month's release is already here, so nothing is downloaded again.
            Assert.False(second.Updated);
            Assert.Equal(lastMonth, second.Manifest.Version);
            Assert.Single(Directory.GetFiles(folder, "*.csv.gz"));
        } finally {
            Directory.Delete(folder, recursive: true);
        }
    }

    [Fact]
    public async Task AReleaseAlreadyPresentIsNotDownloadedAgain() {
        int requests = 0;
        var handler = new HttpStubMessageHandler((_, _) => {
            requests++;
            return new HttpResponseMessage(HttpStatusCode.OK) { Content = new ByteArrayContent(Gzip("192.0.2.0,192.0.2.255,64500,Example\n")) };
        });
        string folder = TempFolder();
        var options = new IpDatasetUpdateOptions { HttpClient = new HttpClient(handler) };
        try {
            await IpDatasets.UpdateAsync(IpDatasetKind.DbIpLiteAsn, folder, options);
            IpDatasetUpdateResult again = await IpDatasets.UpdateAsync(IpDatasetKind.DbIpLiteAsn, folder, options);

            Assert.False(again.Updated);
            Assert.Null(again.Dataset);
            Assert.Equal(1, requests);
        } finally {
            Directory.Delete(folder, recursive: true);
        }
    }

    [Fact]
    public async Task ADownloadThatDoesNotParseLeavesTheWorkingDatasetInPlace() {
        bool broken = false;
        var handler = new HttpStubMessageHandler((_, _) => new HttpResponseMessage(HttpStatusCode.OK) {
            Content = new ByteArrayContent(Gzip(broken ? "<html>maintenance</html>\n" : "192.0.2.0,192.0.2.255,SE\n"))
        });
        string folder = TempFolder();
        var options = new IpDatasetUpdateOptions { HttpClient = new HttpClient(handler), Force = true };
        try {
            await IpDatasets.UpdateAsync(IpDatasetKind.DbIpLiteCountry, folder, options);
            broken = true;

            await Assert.ThrowsAnyAsync<Exception>(() => IpDatasets.UpdateAsync(IpDatasetKind.DbIpLiteCountry, folder, options));

            Assert.Equal("SE", IpDatasets.Load(IpDatasetKind.DbIpLiteCountry, folder).Lookup(IPAddress.Parse("192.0.2.1"))!.CountryCode);
            Assert.Equal(new[] { "dbip-country-lite.csv.gz", "dbip-country-lite.csv.gz.manifest.json" },
                Directory.GetFiles(folder).Select(Path.GetFileName).OrderBy(n => n, StringComparer.Ordinal));
        } finally {
            Directory.Delete(folder, recursive: true);
        }
    }

    [Fact]
    public async Task GeoLite2IsDownloadedWithBasicAuthenticationAndExtracted() {
        byte[] archive;
        using (var buffer = new MemoryStream()) {
            using (var zip = new ZipArchive(buffer, ZipArchiveMode.Create, leaveOpen: true)) {
                void Add(string name, string text) {
                    using var writer = new StreamWriter(zip.CreateEntry("GeoLite2-ASN-CSV_20261128/" + name).Open());
                    writer.Write(text);
                }
                Add("GeoLite2-ASN-Blocks-IPv4.csv", "network,autonomous_system_number,autonomous_system_organization\n192.0.2.0/24,64500,Example\n");
                Add("COPYRIGHT.txt", "x");
            }
            archive = buffer.ToArray();
        }
        string? authorization = null;
        var handler = new HttpStubMessageHandler((request, _) => {
            authorization = request.Headers.Authorization?.ToString();
            return new HttpResponseMessage(HttpStatusCode.OK) { Content = new ByteArrayContent(archive) };
        });
        string folder = TempFolder();
        try {
            IpDatasetUpdateResult result = await IpDatasets.UpdateAsync(IpDatasetKind.GeoLite2Asn, folder,
                new IpDatasetUpdateOptions { HttpClient = new HttpClient(handler), MaxMindAccountId = "12345", MaxMindLicenseKey = "secret" });

            Assert.Equal("Basic " + Convert.ToBase64String(Encoding.UTF8.GetBytes("12345:secret")), authorization);
            Assert.Equal("20261128", result.Manifest.Version);
            Assert.DoesNotContain("secret", result.Manifest.SourceUrl);
            Assert.Equal(new[] { "GeoLite2-ASN-Blocks-IPv4.csv" }, Directory.GetFiles(result.Path).Select(Path.GetFileName));
            Assert.Equal(64500, IpDatasets.Load(IpDatasetKind.GeoLite2Asn, folder).Lookup(IPAddress.Parse("192.0.2.9"))!.Asn);
        } finally {
            Directory.Delete(folder, recursive: true);
        }
    }

    [Fact]
    public async Task TokenDatasetsRefuseToStartWithoutCredentials() {
        await Assert.ThrowsAsync<ArgumentException>(() => IpDatasets.UpdateAsync(IpDatasetKind.IpinfoLite, TempFolder()));
        await Assert.ThrowsAsync<ArgumentException>(() => IpDatasets.UpdateAsync(IpDatasetKind.GeoLite2City, TempFolder(), new IpDatasetUpdateOptions { MaxMindAccountId = "1" }));
    }
}

public class TestHostingRangeUpdater {
    private static HostingRangeUpdater.HostingRangeSources Sources() {
        var aws = new StringBuilder("{\"prefixes\":[");
        aws.Append("{\"ip_prefix\":\"198.18.0.0/24\",\"service\":\"AMAZON\",\"region\":\"eu-west-1\"},");
        aws.Append("{\"ip_prefix\":\"198.18.0.0/24\",\"service\":\"EC2\",\"region\":\"eu-west-1\"},");
        aws.Append("{\"ip_prefix\":\"198.18.1.0/24\",\"service\":\"CLOUDFRONT\",\"region\":\"GLOBAL\"}");
        for (int i = 0; i < 1000; i++) {
            aws.Append($",{{\"ip_prefix\":\"10.{i / 256}.{i % 256}.0/24\",\"service\":\"AMAZON\",\"region\":\"us-east-1\"}}");
        }
        aws.Append("],\"ipv6_prefixes\":[{\"ipv6_prefix\":\"2001:db8:a::/48\",\"service\":\"S3\",\"region\":\"eu-west-1\"}]}");

        string google = "{\"prefixes\":[" + string.Join(",", Enumerable.Range(0, 100).Select(i => $"{{\"ipv4Prefix\":\"100.64.{i}.0/24\",\"scope\":\"europe-west1\"}}")) + "]}";
        string azure = "{\"changeNumber\":7,\"cloud\":\"Public\",\"values\":[" +
            "{\"name\":\"AzureCloud.westeurope\",\"properties\":{\"region\":\"westeurope\",\"systemService\":\"\",\"addressPrefixes\":[" +
            string.Join(",", Enumerable.Range(0, 1000).Select(i => $"\"172.{16 + i / 256}.{i % 256}.0/24\"")) + "]}}," +
            "{\"name\":\"AzureFrontDoor.Frontend\",\"properties\":{\"region\":\"\",\"systemService\":\"AzureFrontDoor\",\"addressPrefixes\":[\"192.0.2.0/25\"]}}," +
            "{\"name\":\"Storage.westeurope\",\"properties\":{\"region\":\"westeurope\",\"systemService\":\"AzureStorage\",\"addressPrefixes\":[\"203.0.113.0/24\"]}}]}";
        string oracle = "{\"regions\":[{\"region\":\"eu-frankfurt-1\",\"cidrs\":[" + string.Join(",", Enumerable.Range(0, 100).Select(i => $"{{\"cidr\":\"100.65.{i}.0/24\",\"tags\":[\"OCI\"]}}")) + "]}]}";
        string geofeed(int second) => "# self-published geofeed\n" + string.Join("\n", Enumerable.Range(0, 100).Select(i => $"100.{second}.{i}.0/24,NL,NL-NH,Amsterdam,1098")) + "\n";
        return new HostingRangeUpdater.HostingRangeSources {
            Aws = aws.ToString(), GoogleCloud = google, Azure = azure, AzureUrl = "test", Oracle = oracle,
            Cloudflare = string.Join("\n", Enumerable.Range(0, 10).Select(i => $"100.66.{i}.0/24")),
            Fastly = "{\"addresses\":[" + string.Join(",", Enumerable.Range(0, 10).Select(i => $"\"100.67.{i}.0/24\"")) + "]}",
            Akamai = "100.68.0.0/24\n100.68.1.0/24\n2001:db8:b::/48\n",
            DigitalOcean = geofeed(69), Linode = geofeed(70)
        };
    }

    [Fact]
    public void BuildsACatalogFromEverySourceAndKeepsTheSpecificAwsService() {
        string text = HostingRangeUpdater.Build(Sources(), DateTimeOffset.UtcNow, out var counts);
        HostingRangeCatalog catalog = HostingRangeCatalog.Parse(new StringReader(text));

        HostingAttribution ec2 = catalog.Match("198.18.0.5")!;
        Assert.Equal(("Amazon Web Services", "EC2", "eu-west-1", HostingKind.Cloud), (ec2.Provider, ec2.Service, ec2.Region, ec2.Kind));
        Assert.Equal(HostingKind.Cdn, catalog.Match("198.18.1.5")!.Kind);
        Assert.Equal(("Microsoft Azure", "westeurope"), (catalog.Match("172.16.0.1")!.Provider, catalog.Match("172.16.0.1")!.Region));
        Assert.Equal(HostingKind.Cdn, catalog.Match("192.0.2.1")!.Kind);
        Assert.Null(catalog.Match("203.0.113.1"));
        Assert.Equal(("DigitalOcean", "Amsterdam"), (catalog.Match("100.69.3.1")!.Provider, catalog.Match("100.69.3.1")!.Region));
        Assert.Equal("Oracle Cloud", catalog.Match("100.65.1.1")!.Provider);
        Assert.Equal(HostingKind.Hosting, catalog.Match("192.0.2.200", 24940)!.Kind);
        Assert.Equal(1001, counts["Microsoft Azure"]);
    }

    [Fact]
    public void ATruncatedSourceStopsTheBuild() {
        HostingRangeUpdater.HostingRangeSources sources = Sources();
        sources.Oracle = "{\"regions\":[]}";

        var error = Assert.Throws<InvalidDataException>(() => HostingRangeUpdater.Build(sources, DateTimeOffset.UtcNow, out _));
        Assert.Contains("Oracle Cloud", error.Message);
    }

    [Fact]
    public void EachAddressFamilyListMustHoldPrefixesOfThatFamily() {
        Assert.Equal("2001:db8::/32\n", HostingRangeUpdater.RequirePrefixList("2001:db8::/32\n", "v6", ipv6: true));

        var error = Assert.Throws<InvalidDataException>(() => HostingRangeUpdater.RequirePrefixList("<html>Service unavailable</html>", "https://example.net/ips-v6", ipv6: true));
        Assert.Contains("IPv6", error.Message);
        Assert.Throws<InvalidDataException>(() => HostingRangeUpdater.RequirePrefixList("192.0.2.0/24\n", "v6", ipv6: true));
    }

    [Fact]
    public void FindsTheWeeklyAzureFileOnTheDetailsPage() {
        const string page = "<a href=\"https://download.microsoft.com/download/7/1/d/71d86715/ServiceTags_Public_20261123.json\" class=\"btn\">Download</a>";

        Assert.Equal("https://download.microsoft.com/download/7/1/d/71d86715/ServiceTags_Public_20261123.json", HostingRangeUpdater.FindAzureServiceTagsUrl(page));
        Assert.Null(HostingRangeUpdater.FindAzureServiceTagsUrl("<html>moved</html>"));
    }
}
