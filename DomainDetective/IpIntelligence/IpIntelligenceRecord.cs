using System;
using System.Collections.Generic;
using System.Net;
using System.Threading;
using System.Threading.Tasks;

namespace DomainDetective.IpIntelligence;

/// <summary>What a country or location value describes.</summary>
public enum IpLocationBasis {
    /// <summary>No location is known.</summary>
    None,
    /// <summary>Where a geolocation dataset places the address.</summary>
    Geolocation,
    /// <summary>Where the holder of the network is registered, from the registry. Not where the server is.</summary>
    Registration
}

/// <summary>
/// Source and licence of IP data. Most free datasets require their notice to be shown wherever their data appears,
/// so reports should print <see cref="Notice"/> for every attribution in a result.
/// </summary>
public sealed class IpDataAttribution {
    /// <summary>Creates an attribution.</summary>
    /// <param name="provider">Provider name.</param>
    /// <param name="license">Licence name.</param>
    /// <param name="url">Provider or licence URL to link.</param>
    /// <param name="notice">Text that must accompany the data.</param>
    public IpDataAttribution(string provider, string license, string url, string notice) {
        Provider = provider ?? string.Empty;
        License = license ?? string.Empty;
        Url = url ?? string.Empty;
        Notice = notice ?? string.Empty;
    }

    /// <summary>Provider name, for example "DB-IP".</summary>
    public string Provider { get; }

    /// <summary>Licence name, for example "CC BY 4.0".</summary>
    public string License { get; }

    /// <summary>URL to link from the notice.</summary>
    public string Url { get; }

    /// <summary>Text that must accompany the data, for example "IP Geolocation by DB-IP".</summary>
    public string Notice { get; }

    /// <summary>DB-IP Lite datasets (CC BY 4.0).</summary>
    public static IpDataAttribution DbIp { get; } = new("DB-IP", "CC BY 4.0", "https://db-ip.com", "IP Geolocation by DB-IP");

    /// <summary>IPinfo Lite dataset (CC BY-SA 4.0).</summary>
    public static IpDataAttribution Ipinfo { get; } = new("IPinfo", "CC BY-SA 4.0", "https://ipinfo.io", "IP address data powered by IPinfo");

    /// <summary>MaxMind GeoLite2 datasets (GeoLite End User License Agreement).</summary>
    public static IpDataAttribution MaxMind { get; } = new("MaxMind", "GeoLite EULA", "https://www.maxmind.com",
        "This product includes GeoLite2 data created by MaxMind, available from https://www.maxmind.com");

    /// <summary>Registration data from the regional internet registries.</summary>
    public static IpDataAttribution Rdap { get; } = new("RDAP", "Registry terms of use", "https://www.iana.org/assignments/rdap-bootstrap",
        "Registration data from the regional internet registries (RDAP)");

    /// <inheritdoc />
    public override string ToString() => Notice;
}

/// <summary>What one provider knows about an address. Empty strings mean the provider has no value.</summary>
public sealed class IpIntelligenceRecord {
    /// <summary>Provider that produced the record, for example "DB-IP IP to City Lite".</summary>
    public string Source { get; init; } = string.Empty;

    /// <summary>Whether <see cref="CountryCode"/> is a geolocation or the registered country.</summary>
    public IpLocationBasis LocationBasis { get; init; }

    /// <summary>ISO 3166-1 alpha-2 country code, upper case.</summary>
    public string CountryCode { get; init; } = string.Empty;

    /// <summary>Country name.</summary>
    public string CountryName { get; init; } = string.Empty;

    /// <summary>Region, state or province.</summary>
    public string Region { get; init; } = string.Empty;

    /// <summary>City.</summary>
    public string City { get; init; } = string.Empty;

    /// <summary>Autonomous system number.</summary>
    public int? Asn { get; init; }

    /// <summary>Organisation operating the autonomous system.</summary>
    public string AsOrganization { get; init; } = string.Empty;

    /// <summary>The range the provider matched, in CIDR notation or as "first - last".</summary>
    public string Network { get; init; } = string.Empty;

    /// <summary>Registered name of the network, for example an RDAP network name.</summary>
    public string NetworkName { get; init; } = string.Empty;

    /// <summary>Organisation holding the network, from registration data.</summary>
    public string Organization { get; init; } = string.Empty;

    /// <summary>Where to report abuse, from registration data.</summary>
    public RdapContact? AbuseContact { get; init; }
}

/// <summary>A source of IP intelligence: an offline dataset, a registry or a service.</summary>
public interface IIpIntelligenceProvider {
    /// <summary>Provider name used as the source of its values.</summary>
    string Name { get; }

    /// <summary>Licence and notice that must accompany this provider's data.</summary>
    IpDataAttribution Attribution { get; }

    /// <summary>Looks up <paramref name="address"/>; returns null when the provider knows nothing about it.</summary>
    /// <param name="address">Address to look up.</param>
    /// <param name="cancellationToken">Cancellation token.</param>
    Task<IpIntelligenceRecord?> LookupAsync(IPAddress address, CancellationToken cancellationToken = default);
}

/// <summary>Combined answer from several providers, with the source of each value.</summary>
public sealed class IpIntelligenceResult {
    /// <summary>Address looked up.</summary>
    public string Address { get; init; } = string.Empty;

    /// <summary>ISO country code.</summary>
    public string CountryCode { get; init; } = string.Empty;

    /// <summary>Country name.</summary>
    public string CountryName { get; init; } = string.Empty;

    /// <summary>Region, state or province.</summary>
    public string Region { get; init; } = string.Empty;

    /// <summary>City.</summary>
    public string City { get; init; } = string.Empty;

    /// <summary>Whether the location is a geolocation or the registered country.</summary>
    public IpLocationBasis LocationBasis { get; init; }

    /// <summary>Provider that supplied the location.</summary>
    public string LocationSource { get; init; } = string.Empty;

    /// <summary>Autonomous system number.</summary>
    public int? Asn { get; init; }

    /// <summary>Organisation operating the autonomous system.</summary>
    public string AsOrganization { get; init; } = string.Empty;

    /// <summary>Provider that supplied the autonomous system.</summary>
    public string AsnSource { get; init; } = string.Empty;

    /// <summary>The matching range from the first provider that reported one.</summary>
    public string Network { get; init; } = string.Empty;

    /// <summary>Registered network name.</summary>
    public string NetworkName { get; init; } = string.Empty;

    /// <summary>Organisation holding the network.</summary>
    public string Organization { get; init; } = string.Empty;

    /// <summary>Where to report abuse.</summary>
    public RdapContact? AbuseContact { get; init; }

    /// <summary>Every provider's record, in provider order.</summary>
    public IReadOnlyList<IpIntelligenceRecord> Records { get; init; } = Array.Empty<IpIntelligenceRecord>();

    /// <summary>Notices for the providers whose values appear in this result.</summary>
    public IReadOnlyList<IpDataAttribution> Attributions { get; init; } = Array.Empty<IpDataAttribution>();

    /// <summary>Providers that failed, as "provider: message".</summary>
    public IReadOnlyList<string> Errors { get; init; } = Array.Empty<string>();
}
