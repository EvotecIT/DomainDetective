using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Threading;
using System.Threading.Tasks;

namespace DomainDetective.IpIntelligence;

/// <summary>
/// Asks providers in order and combines their answers. Location fields come together from the first provider that
/// has a country; the autonomous system and its organisation come together from the first provider that has an ASN;
/// network, registration and abuse details come from the first provider that has each. Put the provider you trust
/// most for a field first, for example a DB-IP Lite city and ASN dataset followed by <see cref="RdapRegistrationProvider"/>.
/// </summary>
public sealed class IpIntelligenceResolver {
    /// <summary>Creates a resolver.</summary>
    /// <param name="providers">Providers in order of preference.</param>
    public IpIntelligenceResolver(IEnumerable<IIpIntelligenceProvider> providers) {
        if (providers == null) {
            throw new ArgumentNullException(nameof(providers));
        }
        Providers = providers.Where(static p => p != null).ToArray();
    }

    /// <summary>Providers in order of preference.</summary>
    public IReadOnlyList<IIpIntelligenceProvider> Providers { get; }

    /// <summary>Looks up an address given as text.</summary>
    /// <param name="address">IPv4 or IPv6 address.</param>
    /// <param name="cancellationToken">Cancellation token.</param>
    /// <exception cref="FormatException"><paramref name="address"/> is not an IP address.</exception>
    public Task<IpIntelligenceResult> LookupAsync(string address, CancellationToken cancellationToken = default) {
        if (string.IsNullOrWhiteSpace(address) || !IPAddress.TryParse(address.Trim(), out IPAddress? parsed)) {
            throw new FormatException($"'{address}' is not an IP address.");
        }
        return LookupAsync(parsed, cancellationToken);
    }

    /// <summary>Looks up <paramref name="address"/> with every provider and combines the answers.</summary>
    /// <param name="address">Address to look up.</param>
    /// <param name="cancellationToken">Cancellation token.</param>
    public async Task<IpIntelligenceResult> LookupAsync(IPAddress address, CancellationToken cancellationToken = default) {
        if (address == null) {
            throw new ArgumentNullException(nameof(address));
        }
        if (address.IsIPv4MappedToIPv6) {
            address = address.MapToIPv4();
        }

        var records = new List<(IIpIntelligenceProvider Provider, IpIntelligenceRecord Record)>();
        var errors = new List<string>();
        foreach (IIpIntelligenceProvider provider in Providers) {
            try {
                IpIntelligenceRecord? record = await provider.LookupAsync(address, cancellationToken).ConfigureAwait(false);
                if (record != null) {
                    records.Add((provider, record));
                }
            } catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested) {
                throw;
            } catch (Exception ex) {
                errors.Add(provider.Name + ": " + ex.Message);
            }
        }

        var used = new List<IIpIntelligenceProvider>();
        var location = First(records, static r => r.CountryCode.Length > 0, used);
        var system = First(records, static r => r.Asn.HasValue, used);
        var network = First(records, static r => r.Network.Length > 0, used);
        var networkName = First(records, static r => r.NetworkName.Length > 0, used);
        var organization = First(records, static r => r.Organization.Length > 0, used);
        var abuse = First(records, static r => r.AbuseContact != null, used);

        return new IpIntelligenceResult {
            Address = address.ToString(),
            CountryCode = location?.CountryCode ?? string.Empty,
            CountryName = location?.CountryName ?? string.Empty,
            Region = location?.Region ?? string.Empty,
            City = location?.City ?? string.Empty,
            LocationBasis = location?.LocationBasis ?? IpLocationBasis.None,
            LocationSource = location?.Source ?? string.Empty,
            Asn = system?.Asn,
            AsOrganization = system?.AsOrganization ?? string.Empty,
            AsnSource = system?.Source ?? string.Empty,
            Network = network?.Network ?? string.Empty,
            NetworkName = networkName?.NetworkName ?? string.Empty,
            Organization = organization?.Organization ?? string.Empty,
            AbuseContact = abuse?.AbuseContact,
            Records = records.Select(static r => r.Record).ToArray(),
            Attributions = used.Select(static p => p.Attribution).Where(static a => a.Notice.Length > 0).Distinct().ToArray(),
            Errors = errors
        };
    }

    private static IpIntelligenceRecord? First(List<(IIpIntelligenceProvider Provider, IpIntelligenceRecord Record)> records,
        Func<IpIntelligenceRecord, bool> has, List<IIpIntelligenceProvider> used) {
        foreach (var (provider, record) in records) {
            if (!has(record)) {
                continue;
            }
            if (!used.Contains(provider)) {
                used.Add(provider);
            }
            return record;
        }
        return null;
    }
}
