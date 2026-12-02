using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Threading;
using System.Threading.Tasks;
using DomainDetective.IpIntelligence;

namespace DomainDetective;

/// <summary>
/// Provides geolocation information from IP intelligence providers: offline datasets such as DB-IP Lite added with
/// <see cref="AddProvider"/>, and the small "ip,country,region" CSV files read by <see cref="LoadDatabase"/>.
/// </summary>
/// <para>Part of the DomainDetective project.</para>
public sealed class GeoIpAnalysis {
    private IIpIntelligenceProvider[] _providers = Array.Empty<IIpIntelligenceProvider>();
    private IpRangeDataset[] _csv = Array.Empty<IpRangeDataset>();
    private readonly object _sync = new();

    /// <summary>Providers asked before the CSV databases, in the order they were added.</summary>
    public IReadOnlyList<IIpIntelligenceProvider> Providers => _providers;

    /// <summary>Adds a provider; providers are asked in the order they were added, before any CSV database.</summary>
    /// <param name="provider">Provider to add, for example <see cref="IpDatasets.Load"/> of DB-IP City Lite.</param>
    public void AddProvider(IIpIntelligenceProvider provider) {
        if (provider == null) throw new ArgumentNullException(nameof(provider));
        lock (_sync) {
            _providers = _providers.Concat(new[] { provider }).ToArray();
        }
    }

    /// <summary>Loads entries from a CSV file.</summary>
    /// <param name="filePath">
    /// Path to a CSV file with an "ip,country,region" header. The first column may be an address, a CIDR prefix or a
    /// "first-last" range.
    /// </param>
    /// <param name="clearExisting">When true the CSV databases loaded earlier are dropped.</param>
    public void LoadDatabase(string filePath, bool clearExisting = true) {
        if (string.IsNullOrWhiteSpace(filePath)) {
            throw new ArgumentNullException(nameof(filePath));
        }
        using var reader = new StreamReader(File.OpenRead(filePath));
        AddCsv(IpRangeDataset.ReadSimpleCsv(reader, Path.GetFileName(filePath)), clearExisting);
    }

    /// <summary>Loads entries from the embedded sample database.</summary>
    /// <param name="clearExisting">When true the CSV databases loaded earlier are dropped.</param>
    public void LoadBuiltinDatabase(bool clearExisting = true) {
        using var stream = typeof(GeoIpAnalysis).Assembly.GetManifestResourceStream("DomainDetective.geoip.csv");
        if (stream != null) {
            using var reader = new StreamReader(stream);
            AddCsv(IpRangeDataset.ReadSimpleCsv(reader, "geoip.csv"), clearExisting);
        }
    }

    private void AddCsv(IpRangeDataset dataset, bool clearExisting) {
        lock (_sync) {
            // A later CSV wins over an earlier one for the same address.
            _csv = clearExisting ? new[] { dataset } : new[] { dataset }.Concat(_csv).ToArray();
        }
    }

    /// <summary>Looks up geolocation information for an IP address.</summary>
    /// <param name="ip">IP address to query.</param>
    /// <returns>Geolocation info or null if not found.</returns>
    /// <remarks>Providers that are not offline datasets are waited on synchronously; prefer <see cref="LookupAsync"/> for those.</remarks>
    public GeoLocationInfo? Lookup(string ip) {
        if (!TryParse(ip, out IPAddress? address)) {
            return null;
        }
        IpIntelligenceRecord? registered = null;
        foreach (IIpIntelligenceProvider provider in _providers) {
            IpIntelligenceRecord? record = provider is IpRangeDataset dataset
                ? dataset.Lookup(address!)
                : provider.LookupAsync(address!).ConfigureAwait(false).GetAwaiter().GetResult();
            if (IsGeolocation(record, ref registered)) {
                return ToInfo(record!);
            }
        }
        return LookupCsv(address!) ?? ToInfo(registered);
    }

    /// <summary>Asynchronously looks up geolocation information.</summary>
    /// <param name="ip">IP address to query.</param>
    /// <param name="ct">Cancellation token.</param>
    public async Task<GeoLocationInfo?> LookupAsync(string ip, CancellationToken ct = default) {
        if (!TryParse(ip, out IPAddress? address)) {
            return null;
        }
        IpIntelligenceRecord? registered = null;
        foreach (IIpIntelligenceProvider provider in _providers) {
            IpIntelligenceRecord? record = await provider.LookupAsync(address!, ct).ConfigureAwait(false);
            if (IsGeolocation(record, ref registered)) {
                return ToInfo(record!);
            }
        }
        return LookupCsv(address!) ?? ToInfo(registered);
    }

    // A registered country (RDAP, GeoLite2 fallback) is kept aside so a later provider can still supply a geolocation;
    // it is returned only when nothing else knows the address.
    private static bool IsGeolocation(IpIntelligenceRecord? record, ref IpIntelligenceRecord? registered) {
        if (record == null || record.CountryCode.Length == 0) {
            return false;
        }
        if (record.LocationBasis == IpLocationBasis.Registration) {
            registered ??= record;
            return false;
        }
        return true;
    }

    private GeoLocationInfo? LookupCsv(IPAddress address) {
        foreach (IpRangeDataset dataset in _csv) {
            GeoLocationInfo? info = ToInfo(dataset.Lookup(address));
            if (info != null) {
                return info;
            }
        }
        return null;
    }

    private static GeoLocationInfo? ToInfo(IpIntelligenceRecord? record) {
        if (record == null || record.CountryCode.Length == 0) return null;
        return new GeoLocationInfo {
            Country = record.CountryCode,
            Region = record.Region,
            City = record.City,
            Source = record.Source
        };
    }

    private static bool TryParse(string ip, out IPAddress? address) {
        address = null;
        return !string.IsNullOrWhiteSpace(ip) && IPAddress.TryParse(ip.Trim(), out address);
    }
}
