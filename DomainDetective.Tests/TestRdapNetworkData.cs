using DomainDetective.IpIntelligence;
using System;
using System.Text.Json;

namespace DomainDetective.Tests;

public class TestRdapNetworkData {
    // Shape of a RIPE NCC answer: the abuse contact sits under the registrant organisation, and the range is in cidr0.
    private const string Network = """
        {
          "objectClassName": "ip network",
          "handle": "192.0.2.0 - 192.0.2.255",
          "startAddress": "192.0.2.0",
          "endAddress": "192.0.2.255",
          "ipVersion": "v4",
          "name": "EXAMPLE-NET",
          "type": "ASSIGNED PI",
          "country": "nl",
          "parentHandle": "192.0.0.0 - 192.0.255.255",
          "cidr0_cidrs": [ { "v4prefix": "192.0.2.0", "length": 24 } ],
          "events": [
            { "eventAction": "registration", "eventDate": "2011-04-05T10:00:00Z" },
            { "eventAction": "last changed", "eventDate": "2024-02-01T08:30:00Z" }
          ],
          "entities": [
            {
              "handle": "ORG-EX1-RIPE",
              "roles": [ "registrant" ],
              "vcardArray": [ "vcard", [ [ "version", {}, "text", "4.0" ], [ "fn", {}, "text", "Example Holding B.V." ], [ "kind", {}, "text", "org" ] ] ],
              "entities": [
                {
                  "handle": "AR1-RIPE",
                  "roles": [ "abuse" ],
                  "vcardArray": [ "vcard", [
                    [ "fn", {}, "text", "Abuse desk" ],
                    [ "email", {}, "text", "abuse@example.net" ],
                    [ "tel", { "type": "voice" }, "uri", "tel:+31-20-555-0100" ]
                  ] ]
                }
              ]
            },
            { "handle": "TECH1-RIPE", "roles": [ "technical" ] }
          ]
        }
        """;

    [Fact]
    public void ReadsTheNetworkRegistrationAndFindsANestedAbuseContact() {
        RdapIpNetwork network = JsonSerializer.Deserialize<RdapIpNetwork>(Network, RdapJson.Options)!;

        Assert.Equal(("ASSIGNED PI", "192.0.0.0 - 192.0.255.255", "v4"), (network.Type, network.ParentHandle, network.IpVersion));
        Assert.Equal("192.0.2.0/24", network.Cidr);
        Assert.Equal(new DateTimeOffset(2011, 4, 5, 10, 0, 0, TimeSpan.Zero), network.Registered);
        Assert.Equal(new DateTimeOffset(2024, 2, 1, 8, 30, 0, TimeSpan.Zero), network.LastChanged);
        Assert.Equal("Example Holding B.V.", network.Registrant!.Contact!.Name);
        Assert.Equal("abuse@example.net", network.AbuseContact!.Email);
        Assert.Equal(new[] { "+31-20-555-0100" }, network.AbuseContact.Phones);
    }

    [Fact]
    public void RegistrationProviderReportsTheRegisteredCountryAsRegistrationNotGeolocation() {
        RdapIpNetwork network = JsonSerializer.Deserialize<RdapIpNetwork>(Network, RdapJson.Options)!;

        IpIntelligenceRecord record = RdapRegistrationProvider.FromNetwork(network);

        Assert.Equal(("NL", IpLocationBasis.Registration), (record.CountryCode, record.LocationBasis));
        Assert.Equal(("192.0.2.0/24", "EXAMPLE-NET", "Example Holding B.V."), (record.Network, record.NetworkName, record.Organization));
        Assert.Equal("abuse@example.net", record.AbuseContact!.Email);
    }

    [Fact]
    public void ReadsAutonomousSystemCountryHolderAndEvents() {
        const string json = """
            {
              "handle": "AS64500", "startAutnum": 64500, "endAutnum": 64500, "name": "EXAMPLE-AS", "country": "SE",
              "events": [ { "eventAction": "registration", "eventDate": "2001-09-17T00:00:00Z" } ],
              "entities": [
                { "roles": [ "registrant" ], "vcardArray": [ "vcard", [ [ "fn", {}, "text", "Example AB" ] ] ] },
                { "roles": [ "abuse" ], "vcardArray": [ "vcard", [ [ "email", {}, "text", "noc@example.se" ] ] ] }
              ]
            }
            """;

        RdapAutnum autnum = JsonSerializer.Deserialize<RdapAutnum>(json, RdapJson.Options)!;

        Assert.Equal(("SE", "Example AB", "noc@example.se"), (autnum.Country, autnum.Registrant!.Contact!.Name, autnum.AbuseContact!.Email));
        Assert.Equal(2001, autnum.Registered!.Value.Year);
    }

    [Fact]
    public void ExplicitNullRolesAndEntitiesDoNotBreakTheContactSearch() {
        const string json = """
            {
              "startAddress": "192.0.2.0", "endAddress": "192.0.2.255",
              "entities": [
                { "roles": null, "entities": null },
                { "roles": [ "registrant" ], "entities": null, "vcardArray": [ "vcard", [ [ "fn", {}, "text", "Example Ltd" ] ] ] }
              ]
            }
            """;

        RdapIpNetwork network = JsonSerializer.Deserialize<RdapIpNetwork>(json, RdapJson.Options)!;

        Assert.Equal("Example Ltd", network.Registrant!.Contact!.Name);
        Assert.Null(network.AbuseContact);
    }
}
