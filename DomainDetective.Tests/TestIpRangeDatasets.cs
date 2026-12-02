using DomainDetective.IpIntelligence;
using System;
using System.IO;
using System.IO.Compression;
using System.Net;
using System.Text;

namespace DomainDetective.Tests;

public class TestIpRangeDatasets {
    private static IpIntelligenceRecord? Find(IpRangeDataset dataset, string address) => dataset.Lookup(IPAddress.Parse(address));

    [Fact]
    public void DbIpCountryAnswersInsideRangesOnlyAndSkipsUnassignedSpace() {
        IpRangeDataset dataset = IpRangeDataset.ReadDbIpLite(new StringReader(
            "198.51.100.0,198.51.100.127,DE\n" +
            "198.51.100.128,198.51.100.255,ZZ\n" +
            "2001:db8::,2001:db8:0:ffff:ffff:ffff:ffff:ffff,FR\n"), "2026-12");

        Assert.Equal("DB-IP IP to Country Lite", dataset.Name);
        Assert.Equal("DE", Find(dataset, "198.51.100.0")!.CountryCode);
        Assert.Equal("DE", Find(dataset, "198.51.100.127")!.CountryCode);
        Assert.Null(Find(dataset, "198.51.100.128"));
        Assert.Null(Find(dataset, "198.51.99.255"));
        Assert.Equal("FR", Find(dataset, "2001:db8:0:ffff::1")!.CountryCode);
        Assert.Null(Find(dataset, "2001:db8:1::"));
        Assert.Equal("DE", Find(dataset, "::ffff:198.51.100.5")!.CountryCode);
        Assert.Equal(IpLocationBasis.Geolocation, Find(dataset, "198.51.100.5")!.LocationBasis);
        Assert.Equal("198.51.100.0/25", Find(dataset, "198.51.100.5")!.Network);
    }

    [Fact]
    public void DbIpCityKeepsQuotedCommasAndDbIpAsnReadsTheOrganisation() {
        IpRangeDataset city = IpRangeDataset.ReadDbIpLite(new StringReader(
            "203.0.113.0,203.0.113.255,NA,US,\"District of Columbia\",\"Washington, D.C.\",38.9,-77.0\n"), string.Empty);
        IpRangeDataset asn = IpRangeDataset.ReadDbIpLite(new StringReader(
            "203.0.113.0,203.0.113.255,64500,\"Example Networks, Inc.\"\n"), string.Empty);

        IpIntelligenceRecord place = Find(city, "203.0.113.9")!;
        Assert.Equal("DB-IP IP to City Lite", city.Name);
        Assert.Equal(("US", "District of Columbia", "Washington, D.C."), (place.CountryCode, place.Region, place.City));
        IpIntelligenceRecord system = Find(asn, "203.0.113.9")!;
        Assert.Equal((64500, "Example Networks, Inc."), (system.Asn!.Value, system.AsOrganization));
        Assert.Same(IpDataAttribution.DbIp, asn.Attribution);
    }

    [Theory]
    [InlineData("invalid,invalid,invalid")]
    [InlineData("198.51.100.0,198.51.100.255,ZZ")]
    [InlineData("198.51.100.255,198.51.100.0,DE")]
    public void TheEditionComesFromTheFirstUsableRow(string firstRow) {
        IpRangeDataset asn = IpRangeDataset.ReadDbIpLite(new StringReader(firstRow + "\n192.0.2.0,192.0.2.255,64500,Example\n"), string.Empty);

        Assert.Equal("DB-IP IP to ASN Lite", asn.Name);
        Assert.Equal(64500, Find(asn, "192.0.2.1")!.Asn);
    }

    [Fact]
    public void AShortRowIsSkippedInsteadOfFailingTheLoad() {
        IpRangeDataset asn = IpRangeDataset.ReadDbIpLite(new StringReader(
            "203.0.113.0,203.0.113.255,64500,Example Networks\n" +
            "198.51.100.0,198.51.100.255,64501\n" +
            "192.0.2.0,192.0.2.255,64502,Example Hosting\n"), string.Empty);

        Assert.Null(Find(asn, "198.51.100.1"));
        Assert.Equal(64502, Find(asn, "192.0.2.1")!.Asn);
    }

    [Fact]
    public void NestedRangesAnswerWithTheMostSpecificRangeAndFallBackToTheEnclosingOne() {
        // Unsorted on purpose: the enclosing /16 comes after the ranges nested in it.
        IpRangeDataset dataset = IpRangeDataset.ReadDbIpLite(new StringReader(
            "10.1.2.0,10.1.2.255,FR\n" +
            "10.1.4.0,10.1.4.15,IT\n" +
            "10.1.0.0,10.1.255.255,DE\n" +
            "10.2.0.0,10.2.0.255,PL\n"), string.Empty);

        Assert.Equal("FR", Find(dataset, "10.1.2.200")!.CountryCode);
        Assert.Equal("DE", Find(dataset, "10.1.3.1")!.CountryCode);
        Assert.Equal("IT", Find(dataset, "10.1.4.15")!.CountryCode);
        Assert.Equal("DE", Find(dataset, "10.1.4.16")!.CountryCode);
        Assert.Equal("DE", Find(dataset, "10.1.255.255")!.CountryCode);
        Assert.Equal("PL", Find(dataset, "10.2.0.1")!.CountryCode);
        Assert.Null(Find(dataset, "10.3.0.0"));
    }

    [Fact]
    public void NestedIpv6RangesResolveLikeIpv4() {
        IpRangeDataset dataset = IpRangeDataset.ReadIpinfoLite(new StringReader(
            "network,country,country_code,continent,continent_code,asn,as_name,as_domain\n" +
            "2001:db8::/32,Germany,DE,Europe,EU,AS64500,Example Carrier,example.net\n" +
            "2001:db8:1::/48,Sweden,SE,Europe,EU,AS64502,Example Access,example.se\n" +
            "2001:db8:ff00::/40,Netherlands,NL,Europe,EU,AS64501,Example Edge,example.org\n"), string.Empty);

        Assert.Equal("NL", Find(dataset, "2001:db8:ff12::1")!.CountryCode);
        Assert.Equal("NL", Find(dataset, "2001:db8:ffff:ffff:ffff:ffff:ffff:ffff")!.CountryCode);
        Assert.Equal("SE", Find(dataset, "2001:db8:1:ffff::1")!.CountryCode);
        Assert.Equal("DE", Find(dataset, "2001:db8:feff::1")!.CountryCode);
        Assert.Equal("DE", Find(dataset, "2001:db8::1")!.CountryCode);
        Assert.Null(Find(dataset, "2001:db9::1"));
    }

    [Fact]
    public void IpinfoLiteReadsCountryNamesAndAsnsFromHeaderColumns() {
        IpRangeDataset dataset = IpRangeDataset.ReadIpinfoLite(new StringReader(
            "network,country,country_code,continent,continent_code,asn,as_name,as_domain\n" +
            "192.0.2.0/24,Japan,JP,Asia,AS,AS64510,\"Example, KK\",example.jp\n" +
            "198.51.100.0/24,,,,,AS64511,Anycast Example,example.com\n"), "2026-12-01");

        IpIntelligenceRecord record = Find(dataset, "192.0.2.77")!;
        Assert.Equal(("JP", "Japan", 64510, "Example, KK", "192.0.2.0/24"), (record.CountryCode, record.CountryName, record.Asn!.Value, record.AsOrganization, record.Network));
        IpIntelligenceRecord anycast = Find(dataset, "198.51.100.1")!;
        Assert.Equal((string.Empty, 64511), (anycast.CountryCode, anycast.Asn!.Value));
        Assert.Equal(IpLocationBasis.None, anycast.LocationBasis);
        Assert.Same(IpDataAttribution.Ipinfo, dataset.Attribution);
        Assert.Equal("2026-12-01", dataset.Version);
    }

    [Fact]
    public void GeoLite2JoinsBlocksToLocationsAndFallsBackToTheRegisteredCountry() {
        string folder = Path.Combine(Path.GetTempPath(), "dd-geolite-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(folder);
        try {
            File.WriteAllText(Path.Combine(folder, "GeoLite2-City-Locations-en.csv"),
                "geoname_id,locale_code,continent_code,continent_name,country_iso_code,country_name,subdivision_1_iso_code,subdivision_1_name,subdivision_2_iso_code,subdivision_2_name,city_name,metro_code,time_zone,is_in_european_union\n" +
                "2950159,en,EU,Europe,DE,Germany,BE,\"Land Berlin\",,,Berlin,,Europe/Berlin,1\n" +
                "2635167,en,EU,Europe,GB,\"United Kingdom\",,,,,,,Europe/London,0\n");
            File.WriteAllText(Path.Combine(folder, "GeoLite2-City-Blocks-IPv4.csv"),
                "network,geoname_id,registered_country_geoname_id,represented_country_geoname_id,is_anonymous_proxy,is_satellite_provider,postal_code,latitude,longitude,accuracy_radius\n" +
                "192.0.2.0/24,2950159,2950159,,0,0,10115,52.5,13.4,10\n" +
                "198.51.100.0/24,,2635167,,0,0,,,,\n");
            File.WriteAllText(Path.Combine(folder, "GeoLite2-City-Blocks-IPv6.csv"),
                "network,geoname_id,registered_country_geoname_id,represented_country_geoname_id,is_anonymous_proxy,is_satellite_provider,postal_code,latitude,longitude,accuracy_radius\n" +
                "2001:db8::/32,2950159,2950159,,0,0,,,,\n");

            IpRangeDataset dataset = IpRangeDataset.LoadGeoLite2(folder, "20261128");

            Assert.Equal("MaxMind GeoLite2-City", dataset.Name);
            IpIntelligenceRecord berlin = Find(dataset, "192.0.2.1")!;
            Assert.Equal(("DE", "Land Berlin", "Berlin", IpLocationBasis.Geolocation), (berlin.CountryCode, berlin.Region, berlin.City, berlin.LocationBasis));
            IpIntelligenceRecord registeredOnly = Find(dataset, "198.51.100.1")!;
            Assert.Equal(("GB", IpLocationBasis.Registration), (registeredOnly.CountryCode, registeredOnly.LocationBasis));
            Assert.Equal("Berlin", Find(dataset, "2001:db8::42")!.City);
            Assert.Same(IpDataAttribution.MaxMind, dataset.Attribution);
        } finally {
            Directory.Delete(folder, recursive: true);
        }
    }

    [Fact]
    public void GeoLite2AsnEditionNeedsNoLocationsFile() {
        string folder = Path.Combine(Path.GetTempPath(), "dd-geolite-asn-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(folder);
        try {
            File.WriteAllText(Path.Combine(folder, "GeoLite2-ASN-Blocks-IPv4.csv"),
                "network,autonomous_system_number,autonomous_system_organization\n192.0.2.0/24,64500,\"Example, Org\"\n");

            IpIntelligenceRecord record = Find(IpRangeDataset.LoadGeoLite2(folder), "192.0.2.200")!;

            Assert.Equal((64500, "Example, Org"), (record.Asn!.Value, record.AsOrganization));
        } finally {
            Directory.Delete(folder, recursive: true);
        }
    }

    [Fact]
    public void LoadingAGzipFileDecompressesIt() {
        string path = Path.Combine(Path.GetTempPath(), "dd-dbip-" + Guid.NewGuid().ToString("N") + ".csv.gz");
        try {
            using (var file = File.Create(path))
            using (var gzip = new GZipStream(file, CompressionMode.Compress)) {
                byte[] bytes = Encoding.UTF8.GetBytes("192.0.2.0,192.0.2.255,SE\n");
                gzip.Write(bytes, 0, bytes.Length);
            }

            Assert.Equal("SE", Find(IpRangeDataset.LoadDbIpLite(path), "192.0.2.10")!.CountryCode);
        } finally {
            File.Delete(path);
        }
    }
}
