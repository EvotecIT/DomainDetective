using DomainDetective.IpIntelligence;
using DomainDetective.Providers.Endpoint;
using DomainDetective.Providers.Hosting;
using System;
using System.IO;
using System.Linq;
using System.Net;
using System.Threading;
using System.Threading.Tasks;

namespace DomainDetective.Tests;

public class TestIpIntelligenceResolver {
    private static IpRangeDataset City() => IpRangeDataset.ReadDbIpLite(new StringReader(
        "192.0.2.0,192.0.2.255,EU,DE,Hesse,\"Frankfurt am Main\",50.1,8.7\n"), "2026-12");

    private static IpRangeDataset Asn() => IpRangeDataset.ReadDbIpLite(new StringReader(
        "192.0.2.0,192.0.2.255,64500,Example Carrier\n198.51.100.0,198.51.100.255,64501,Other Carrier\n"), "2026-12");

    private sealed class Registry : IIpIntelligenceProvider {
        public string Name => "Registry";
        public IpDataAttribution Attribution => IpDataAttribution.Rdap;
        public Task<IpIntelligenceRecord?> LookupAsync(IPAddress address, CancellationToken cancellationToken = default) =>
            Task.FromResult<IpIntelligenceRecord?>(new IpIntelligenceRecord {
                Source = Name, LocationBasis = IpLocationBasis.Registration, CountryCode = "NL",
                Network = "192.0.0.0/16", NetworkName = "EXAMPLE-NET", Organization = "Example Holding"
            });
    }

    private sealed class Broken : IIpIntelligenceProvider {
        public string Name => "Broken";
        public IpDataAttribution Attribution => IpDataAttribution.Ipinfo;
        public Task<IpIntelligenceRecord?> LookupAsync(IPAddress address, CancellationToken cancellationToken = default) =>
            throw new InvalidOperationException("offline");
    }

    [Fact]
    public async Task EachFieldComesFromTheFirstProviderThatHasItWithItsSourceAndNotice() {
        var resolver = new IpIntelligenceResolver(new IIpIntelligenceProvider[] { new Broken(), City(), Asn(), new Registry() });

        IpIntelligenceResult result = await resolver.LookupAsync("192.0.2.10");

        Assert.Equal(("DE", "Frankfurt am Main", IpLocationBasis.Geolocation, "DB-IP IP to City Lite"),
            (result.CountryCode, result.City, result.LocationBasis, result.LocationSource));
        Assert.Equal((64500, "Example Carrier", "DB-IP IP to ASN Lite"), (result.Asn!.Value, result.AsOrganization, result.AsnSource));
        Assert.Equal(("EXAMPLE-NET", "Example Holding"), (result.NetworkName, result.Organization));
        Assert.Equal(new[] { IpDataAttribution.DbIp, IpDataAttribution.Rdap }, result.Attributions);
        Assert.Equal(new[] { "Broken: offline" }, result.Errors);
    }

    [Fact]
    public async Task TheRegisteredCountryFillsInOnlyWhenNoGeolocationIsKnown() {
        var resolver = new IpIntelligenceResolver(new IIpIntelligenceProvider[] { City(), Asn(), new Registry() });

        IpIntelligenceResult result = await resolver.LookupAsync("198.51.100.1");

        Assert.Equal(("NL", IpLocationBasis.Registration, "Registry"), (result.CountryCode, result.LocationBasis, result.LocationSource));
        Assert.Equal(64501, result.Asn);
    }
}

public class TestIpNetworkClassifier {
    private static IpNetworkClassification Classify(IpNetworkClassificationInput input) => IpNetworkClassifier.Default.Classify(input);

    [Fact]
    public void APublishedProviderRangeDecidesWithHighConfidence() {
        var hosting = new HostingAttribution { Provider = "Example Cloud", Kind = HostingKind.Cloud, MatchedBy = "192.0.2.0/24", MatchKind = HostingMatchKind.PublishedRange };

        IpNetworkClassification result = Classify(new IpNetworkClassificationInput { Hosting = hosting, AsOrganization = "Example Telecom" });

        Assert.Equal((IpNetworkCategory.Cloud, "Example Cloud", EndpointAttributionConfidence.High), (result.Category, result.Provider, result.Confidence));
        Assert.Contains("192.0.2.0/24", result.Evidence);
    }

    [Fact]
    public void AProviderRangeWithoutAKindLeavesTheDecisionToTheOtherSignals() {
        var hosting = new HostingAttribution { Provider = "Example Operator", MatchedBy = "192.0.2.0/24", MatchKind = HostingMatchKind.PublishedRange };

        IpNetworkClassification result = Classify(new IpNetworkClassificationInput { Hosting = hosting, Organization = "Example State University" });

        Assert.Equal(IpNetworkCategory.Education, result.Category);
    }

    [Theory]
    [InlineData("Example State University", null, null, null, IpNetworkCategory.Education)]
    [InlineData("Example Telecommunications AG", null, null, null, IpNetworkCategory.Isp)]
    [InlineData("Example Webhosting GmbH", null, null, null, IpNetworkCategory.Hosting)]
    [InlineData("Example Telecom", "ASSIGNED PI", "Example Manufacturing Ltd", null, IpNetworkCategory.Enterprise)]
    [InlineData("Example Telecom", "ASSIGNED PI", "Example Manufacturing Ltd", "EXAMPLE-DSL-POOL", IpNetworkCategory.Isp)]
    [InlineData("Example Networks", "direct  allocation", null, null, IpNetworkCategory.Isp)]
    [InlineData("Reduced Example Ltd", null, null, null, IpNetworkCategory.Unknown)]
    public void NamesAndRegistryTypesDecideWhenNoProviderRangeMatches(string asOrganization, string? type, string? holder, string? networkName, IpNetworkCategory expected) {
        IpNetworkClassification result = Classify(new IpNetworkClassificationInput {
            AsOrganization = asOrganization, NetworkType = type, Organization = holder, NetworkName = networkName
        });

        Assert.Equal(expected, result.Category);
        Assert.Equal(expected == IpNetworkCategory.Unknown, result.Evidence.Length == 0);
    }

    [Fact]
    public void RulesAreData() {
        IpNetworkClassifier classifier = IpNetworkClassifier.Parse("""
            { "keywords": [ { "category": "Education", "words": [ "lab*" ] } ], "networkTypes": [] }
            """);

        Assert.Equal(IpNetworkCategory.Education, classifier.Classify(new IpNetworkClassificationInput { AsOrganization = "Example Laboratories" }).Category);
        Assert.Equal(IpNetworkCategory.Unknown, classifier.Classify(new IpNetworkClassificationInput { AsOrganization = "Example University" }).Category);
        Assert.Throws<FormatException>(() => IpNetworkClassifier.Parse("""{ "keywords": [ { "category": "Bogus", "words": [ "x" ] } ] }"""));
    }
}
