using DnsClientX;
using DomainDetective.IpIntelligence;
using System;
using System.IO;
using System.Linq;
using System.Text.Json;
using System.Threading.Tasks;

namespace DomainDetective.Tests;

public class TestIpEnrichmentIntelligence {
    private const string Network = """
        {
          "startAddress": "192.0.2.0", "endAddress": "192.0.2.255", "name": "EXAMPLE-MFG", "type": "ASSIGNED PI", "country": "NL",
          "entities": [ {
            "roles": [ "registrant" ],
            "vcardArray": [ "vcard", [ [ "fn", {}, "text", "Example Manufacturing Ltd" ] ] ],
            "entities": [ { "roles": [ "abuse" ], "vcardArray": [ "vcard", [ [ "email", {}, "text", "abuse@example.net" ] ] ] } ]
          } ]
        }
        """;

    private static IpEnrichmentAnalysis Analysis(IpIntelligenceResolver? intelligence) => new() {
        IncludeMxHostAddresses = false,
        IncludeNsHostAddresses = false,
        IpIntelligence = intelligence,
        QueryOverride = (name, type, _) => Task.FromResult(type == DnsRecordType.A && name.TrimEnd('.') == "example.com"
            ? new[] { new DnsAnswer { Name = "example.com", Type = DnsRecordType.A, TTL = 300, DataRaw = "192.0.2.10" } }
            : Array.Empty<DnsAnswer>()),
        RdapQueryOverride = (_, _) => Task.FromResult(JsonSerializer.Deserialize<RdapIpNetwork>(Network, RdapJson.Options))
    };

    [Fact]
    public async Task ConfiguredDatasetsSupplyLocationAndAsnWhileRdapSuppliesHolderAbuseAndClassification() {
        var intelligence = new IpIntelligenceResolver(new IIpIntelligenceProvider[] {
            IpRangeDataset.ReadDbIpLite(new StringReader("192.0.2.0,192.0.2.255,EU,DE,Hesse,\"Frankfurt am Main\",50.1,8.7\n"), "2026-12"),
            IpRangeDataset.ReadDbIpLite(new StringReader("192.0.2.0,192.0.2.255,64500,Example Telecom\n"), "2026-12")
        });
        IpEnrichmentAnalysis analysis = Analysis(intelligence);

        await analysis.AnalyzeAsync("example.com");

        IpEnrichmentRow row = Assert.Single(analysis.Rows);
        Assert.Equal(("DE", "Frankfurt am Main", IpCountrySource.GeoIp, "DB-IP IP to City Lite"), (row.Country, row.City, row.CountrySource, row.LocationSource));
        Assert.Equal((64500, "Example Telecom", "DB-IP IP to ASN Lite"), (row.Asn, row.AsName, row.AsnSource));
        Assert.Equal(("EXAMPLE-MFG", "ASSIGNED PI", "Example Manufacturing Ltd", "abuse@example.net"), (row.NetworkName, row.NetworkType, row.NetworkHolder, row.AbuseEmail));
        Assert.Equal(IpNetworkCategory.Enterprise, row.Classification!.Category);
        Assert.Equal(new[] { IpDataAttribution.DbIp, IpDataAttribution.Rdap }, analysis.Attributions);
    }

    [Fact]
    public async Task AnAsnWithoutAnOrganisationIsNotNamedAfterTheRdapNetwork() {
        var intelligence = new IpIntelligenceResolver(new IIpIntelligenceProvider[] {
            IpRangeDataset.ReadDbIpLite(new StringReader("192.0.2.0,192.0.2.255,64500,\n"), "2026-12")
        });
        IpEnrichmentAnalysis analysis = Analysis(intelligence);

        await analysis.AnalyzeAsync("example.com");

        IpEnrichmentRow row = Assert.Single(analysis.Rows);
        Assert.Equal((64500, string.Empty, "EXAMPLE-MFG"), (row.Asn, row.AsName, row.NetworkName));
    }

    [Fact]
    public async Task WithoutConfiguredProvidersTheRegisteredCountryIsReportedAsRegistration() {
        IpEnrichmentAnalysis analysis = Analysis(null);

        await analysis.AnalyzeAsync("example.com");

        IpEnrichmentRow row = Assert.Single(analysis.Rows);
        Assert.Equal(("NL", IpCountrySource.RdapRegistration, "RDAP registration"), (row.Country, row.CountrySource, row.LocationSource));
        Assert.Null(row.Asn);
        Assert.Equal(new[] { IpDataAttribution.Rdap }, analysis.Attributions);
    }
}
