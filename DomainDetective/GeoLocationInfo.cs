namespace DomainDetective;

/// <summary>
/// Geolocation information for an IP address.
/// </summary>
/// <para>Part of the DomainDetective project.</para>
public sealed class GeoLocationInfo {
    /// <summary>Country where the IP is located.</summary>
    public string? Country { get; init; }

    /// <summary>Region where the IP is located.</summary>
    public string? Region { get; init; }

    /// <summary>City where the IP is located, when the source has one.</summary>
    public string? City { get; init; }

    /// <summary>Provider or file that supplied the location.</summary>
    public string? Source { get; init; }
}
