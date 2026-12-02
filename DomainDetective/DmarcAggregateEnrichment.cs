using System;
using System.Collections.Generic;
using System.Linq;
using System.Net.Http;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;

namespace DomainDetective;

/// <summary>
/// Enriches DMARC aggregate records with ASN and country info.
/// </summary>
/// <para>Part of the DomainDetective project.</para>
public static class DmarcAggregateEnrichment
{
    private static readonly GeoIpAnalysis _geo = new GeoIpAnalysis();
    private static bool _geoLoaded = false;

    /// <summary>Executes the enrich async operation.</summary>
    public static async Task EnrichAsync(IEnumerable<DmarcAggregateRecord> records, CancellationToken ct = default)
    {
        if (!_geoLoaded)
        {
            try { _geo.LoadBuiltinDatabase(); } catch { }
            _geoLoaded = true;
        }

        var list = records?.ToList() ?? new List<DmarcAggregateRecord>();
        var ips = list.Select(r => r.SourceIp).Where(ip => !string.IsNullOrWhiteSpace(ip)).Distinct(StringComparer.OrdinalIgnoreCase).ToList();

        var asnMap = new Dictionary<string, int?>();
        foreach (var ip in ips)
        {
            ct.ThrowIfCancellationRequested();
            asnMap[ip] = await Helpers.IpNetworkMetadata.OriginAsnAsync(SharedHttpClient.Instance, ip, ct).ConfigureAwait(false);
        }

        foreach (var r in list)
        {
            if (!string.IsNullOrWhiteSpace(r.SourceIp))
            {
                asnMap.TryGetValue(r.SourceIp, out var asn);
                r.Asn = asn;
                r.Country = _geo.Lookup(r.SourceIp)?.Country;
            }
        }
    }
}
