using System;
using System.Net;
using System.Threading;
using System.Threading.Tasks;

namespace DomainDetective.IpIntelligence;

/// <summary>
/// Registration data from the regional internet registries over RDAP: the registered country (where the holder is
/// registered, not where the server is), network range, name and type, holder and abuse contact. Responses are cached
/// by <see cref="RdapClient"/>, so one lookup answers every address in the same network.
/// </summary>
public sealed class RdapRegistrationProvider : IIpIntelligenceProvider {
    /// <summary>Creates a provider.</summary>
    /// <param name="client">RDAP client to use; a new bootstrap client with a memory cache when omitted.</param>
    public RdapRegistrationProvider(RdapClient? client = null) {
        Client = client ?? new RdapClient();
    }

    /// <summary>The RDAP client used for lookups.</summary>
    public RdapClient Client { get; }

    /// <inheritdoc />
    public string Name => "RDAP registration";

    /// <inheritdoc />
    public IpDataAttribution Attribution => IpDataAttribution.Rdap;

    /// <inheritdoc />
    public async Task<IpIntelligenceRecord?> LookupAsync(IPAddress address, CancellationToken cancellationToken = default) {
        if (address == null) {
            throw new ArgumentNullException(nameof(address));
        }
        RdapIpNetwork? network = await Client.QueryIpAsync(address.ToString(), cancellationToken).ConfigureAwait(false);
        return network == null ? null : FromNetwork(network, Name);
    }

    /// <summary>Turns an RDAP network into a record.</summary>
    /// <param name="network">RDAP network response.</param>
    /// <param name="source">Source name for the record.</param>
    public static IpIntelligenceRecord FromNetwork(RdapIpNetwork network, string source = "RDAP registration") {
        if (network == null) {
            throw new ArgumentNullException(nameof(network));
        }
        string country = (network.Country ?? string.Empty).Trim().ToUpperInvariant();
        RdapContact? holder = network.Registrant?.Contact;
        return new IpIntelligenceRecord {
            Source = source,
            LocationBasis = country.Length > 0 ? IpLocationBasis.Registration : IpLocationBasis.None,
            CountryCode = country,
            CountryName = CountryNames.Lookup(country),
            Network = network.Cidr ?? Range(network),
            NetworkName = network.Name ?? string.Empty,
            Organization = holder == null ? string.Empty : holder.Organization.Length > 0 ? holder.Organization : holder.Name,
            AbuseContact = network.AbuseContact
        };
    }

    private static string Range(RdapIpNetwork network) =>
        string.IsNullOrEmpty(network.StartAddress) || string.IsNullOrEmpty(network.EndAddress)
            ? string.Empty
            : network.StartAddress + " - " + network.EndAddress;
}
