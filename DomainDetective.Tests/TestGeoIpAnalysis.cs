using System;
using System.IO;
using DomainDetective.IpIntelligence;

namespace DomainDetective.Tests;

public class TestGeoIpAnalysis {
    [Fact]
    public void BuiltinLookupReturnsData() {
        var analysis = new GeoIpAnalysis();
        analysis.LoadBuiltinDatabase();
        var info = analysis.Lookup("1.1.1.1");
        Assert.NotNull(info);
        Assert.Equal("AU", info!.Country);
    }

    [Fact]
    public void LookupUnknownReturnsNull() {
        var analysis = new GeoIpAnalysis();
        analysis.LoadBuiltinDatabase();
        var info = analysis.Lookup("192.0.2.1");
        Assert.Null(info);
    }

    [Fact]
    public void AddedProvidersAnswerBeforeTheCsvAndCsvRowsMayBeRanges() {
        string path = Path.Combine(Path.GetTempPath(), "dd-geoip-" + Guid.NewGuid().ToString("N") + ".csv");
        File.WriteAllText(path, "ip,country,region\n198.51.100.0/24,CA,Ontario\n203.0.113.0-203.0.113.9,FI,Uusimaa\n");
        try {
            var analysis = new GeoIpAnalysis();
            analysis.LoadDatabase(path);
            analysis.AddProvider(IpRangeDataset.ReadDbIpLite(new StringReader("198.51.100.0,198.51.100.127,EU,DE,Bavaria,Munich,48.1,11.6\n"), string.Empty));

            GeoLocationInfo dataset = analysis.Lookup("198.51.100.1")!;
            Assert.Equal(("DE", "Munich", "DB-IP IP to City Lite"), (dataset.Country, dataset.City, dataset.Source));
            Assert.Equal(("CA", "Ontario"), (analysis.Lookup("198.51.100.200")!.Country, analysis.Lookup("198.51.100.200")!.Region));
            Assert.Equal("FI", analysis.Lookup("203.0.113.9")!.Country);
            Assert.Null(analysis.Lookup("203.0.113.10"));
        } finally {
            File.Delete(path);
        }
    }
}
