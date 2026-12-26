using DomainDetective.IpIntelligence;
using DomainDetective.Providers.Hosting;
using DomainDetective.Helpers;
using DnsClientX;
using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;

namespace DomainDetective;

/// <summary>Indicates where an IP address was discovered.</summary>
public enum IpEnrichmentSourceKind
{
    /// <summary>Defines values for ip address family kind.</summary>
    Unknown = 0,
    /// <summary>Defines values for ip address family kind.</summary>
    Apex = 1,
    /// <summary>Defines values for ip address family kind.</summary>
    Mx = 2,
    /// <summary>Defines values for ip address family kind.</summary>
    Ns = 3,
    /// <summary>Defines values for ip address family kind.</summary>
    Custom = 4
}

/// <summary>Coarse IP address family for reporting.</summary>
public enum IpAddressFamilyKind
{
    /// <summary>Provides ip enrichment source functionality.</summary>
    Unknown = 0,
    /// <summary>Provides ip enrichment source functionality.</summary>
    IPv4 = 1,
    /// <summary>Provides ip enrichment source functionality.</summary>
    IPv6 = 2
}

/// <summary>Input source describing a discovered IP address.</summary>
public sealed class IpEnrichmentSource
{
    /// <summary>Gets or sets the ip address value.</summary>
    public string IpAddress { get; init; } = string.Empty;
    /// <summary>Gets or sets the source host value.</summary>
    public string SourceHost { get; init; } = string.Empty;
    /// <summary>Gets or sets the source kind value.</summary>
    public IpEnrichmentSourceKind SourceKind { get; init; } = IpEnrichmentSourceKind.Unknown;
}

/// <summary>Enriched IP row (source + rDNS + RDAP + geo hints).</summary>
public sealed class IpEnrichmentRow
{
    /// <summary>Gets or sets the ip address value.</summary>
    public string IpAddress { get; init; } = string.Empty;
    /// <summary>Gets or sets the address family value.</summary>
    public IpAddressFamilyKind AddressFamily { get; init; } = IpAddressFamilyKind.Unknown;
    /// <summary>Gets or sets the source kind value.</summary>
    public IpEnrichmentSourceKind SourceKind { get; init; } = IpEnrichmentSourceKind.Unknown;
    /// <summary>Gets or sets the source host value.</summary>
    public string SourceHost { get; init; } = string.Empty;
    /// <summary>Gets or sets the ptr value.</summary>
    public string Ptr { get; init; } = string.Empty;
    /// <summary>Gets or sets the ptr records value.</summary>
    public string PtrRecords { get; init; } = string.Empty;
    /// <summary>Gets or sets the asn value.</summary>
    public int? Asn { get; init; }
    /// <summary>Gets or sets the as name value.</summary>
    public string AsName { get; init; } = string.Empty;
    /// <summary>Gets or sets the cidr value.</summary>
    public string Cidr { get; init; } = string.Empty;
    /// <summary>Gets or sets the country value.</summary>
    public string Country { get; init; } = string.Empty;
    /// <summary>Gets or sets the region value.</summary>
    public string Region { get; init; } = string.Empty;
    /// <summary>Where <see cref="Country"/> came from: the RDAP registration record or the offline GeoIP data.</summary>
    public IpCountrySource CountrySource { get; init; } = IpCountrySource.None;
    /// <summary>
    /// Hosting or CDN provider and what matched it, for example "Cloudflare (CDN) · 104.16.0.0/13". Empty when no
    /// published range or provider network matched.
    /// </summary>
    public string Hosting { get; init; } = string.Empty;
    /// <summary>The hosting match behind <see cref="Hosting"/>: provider, kind, service, region and the range or network.</summary>
    public HostingAttribution? HostingAttribution { get; init; }
    /// <summary>City, when a geolocation dataset with cities is configured.</summary>
    public string City { get; init; } = string.Empty;
    /// <summary>Provider that supplied <see cref="Country"/>, for example "DB-IP IP to City Lite" or "RDAP registration".</summary>
    public string LocationSource { get; init; } = string.Empty;
    /// <summary>Provider that supplied <see cref="Asn"/>, for example "DB-IP IP to ASN Lite" or "RDAP registration".</summary>
    public string AsnSource { get; init; } = string.Empty;
    /// <summary>Registered network name from RDAP.</summary>
    public string NetworkName { get; init; } = string.Empty;
    /// <summary>Registry allocation type from RDAP, for example "ASSIGNED PI" or "DIRECT ALLOCATION".</summary>
    public string NetworkType { get; init; } = string.Empty;
    /// <summary>Organisation holding the network, from RDAP.</summary>
    public string NetworkHolder { get; init; } = string.Empty;
    /// <summary>Where to report abuse for the network, from the RDAP abuse contact.</summary>
    public string AbuseEmail { get; init; } = string.Empty;
    /// <summary>Cloud, CDN, hosting, enterprise, ISP or education, with the evidence that decided it.</summary>
    public IpNetworkClassification? Classification { get; init; }
}

/// <summary>Source of an IP enrichment country value.</summary>
public enum IpCountrySource
{
    /// <summary>No country is known.</summary>
    None,
    /// <summary>
    /// The country the network is registered in: where the holder is registered, not where the server is. It comes from
    /// RDAP or from a dataset's registered-country fallback; <see cref="IpEnrichmentRow.LocationSource"/> names which.
    /// </summary>
    RdapRegistration,
    /// <summary>The offline GeoIP data.</summary>
    GeoIp
}

/// <summary>
/// Enriches discovered IP addresses with reverse DNS (PTR), RDAP network hints (CIDR/country/org),
/// and offline GeoIP hints (when available).
/// </summary>
/// <para>Part of the DomainDetective project.</para>
public sealed class IpEnrichmentAnalysis : IHasAssessments
{
    private static readonly GeoIpAnalysis _geo = new GeoIpAnalysis();
    private static int _geoLoaded;

    /// <summary>Domain being analyzed.</summary>
    public string? Subject { get; private set; }

    /// <summary>DNS client configuration.</summary>
    public DnsConfiguration DnsConfiguration { get; set; } = new();

    /// <summary>Optional override for DNS queries (used by tests).</summary>
    public Func<string, DnsRecordType, CancellationToken, Task<DnsAnswer[]>>? QueryOverride { get; set; }

    /// <summary>RDAP client used for IP lookups.</summary>
    public RdapClient RdapClient { get; set; } = new();

    /// <summary>Optional override for RDAP IP lookups (used by tests/offline callers).</summary>
    public Func<string, CancellationToken, Task<RdapIpNetwork?>>? RdapQueryOverride { get; set; }

    /// <summary>When true, resolves MX host A/AAAA and includes in enrichment.</summary>
    public bool IncludeMxHostAddresses { get; set; } = true;

    /// <summary>When true, resolves NS host A/AAAA and includes in enrichment.</summary>
    public bool IncludeNsHostAddresses { get; set; } = true;

    /// <summary>Maximum number of MX/NS hosts to resolve (per kind).</summary>
    public int MaxHostsPerKind { get; set; } = 20;

    /// <summary>Maximum number of unique IPs to enrich (caps processing for very large estates).</summary>
    public int MaxUniqueIpsToEnrich { get; set; } = 200;

    /// <summary>Maximum concurrent enrichment operations.</summary>
    public int MaxParallelism { get; set; } = 8;

    /// <summary>Published hosting and CDN ranges used to name the provider of each address. Defaults to the bundled catalog.</summary>
    public HostingRangeCatalog? HostingRanges { get; set; }

    /// <summary>
    /// Providers for location and autonomous system, asked before the RDAP registration data, for example DB-IP Lite
    /// city and ASN datasets loaded with <see cref="IpDatasets.Load"/>. When null, the bundled sample GeoIP data is used.
    /// </summary>
    public IpIntelligenceResolver? IpIntelligence { get; set; }

    /// <summary>Rules that classify each network. Defaults to <see cref="IpNetworkClassifier.Default"/>.</summary>
    public IpNetworkClassifier? NetworkClassifier { get; set; }

    /// <summary>Notices of the data providers whose values appear in <see cref="Rows"/>; reports must show them.</summary>
    public IReadOnlyList<IpDataAttribution> Attributions { get; private set; } = Array.Empty<IpDataAttribution>();

    /// <summary>True when processing was capped to protect performance.</summary>
    public bool ResultsCapped { get; private set; }

    /// <summary>
    /// True when a domain had more MX or NS hosts than <see cref="MaxHostsPerKind"/>, so the addresses of the remaining
    /// hosts were never looked at.
    /// </summary>
    public bool HostsCapped { get; private set; }

    /// <summary>
    /// True when an apex, MX, NS or host address lookup did not answer conclusively (for example SERVFAIL or a timeout),
    /// so some addresses may be missing.
    /// </summary>
    public bool DiscoveryIncomplete { get; private set; }

    /// <summary>True when enrichment completed successfully (even if partial data was returned).</summary>
    public bool QuerySucceeded { get; private set; }

    /// <summary>If <see cref="QuerySucceeded"/> is false, this may contain a short reason.</summary>
    public string? FailureReason { get; private set; }

    /// <summary>Unique IP count enriched.</summary>
    public int UniqueIpCount { get; private set; }

    /// <summary>Total row count produced (may include duplicates when the same IP appears from multiple sources).</summary>
    public int RowCount { get; private set; }

    /// <summary>Distinct ASN count (best-effort).</summary>
    public int DistinctAsnCount { get; private set; }

    /// <summary>Distinct country count (best-effort).</summary>
    public int DistinctCountryCount { get; private set; }

    /// <summary>ASN → count (unique IPs).</summary>
    public IReadOnlyDictionary<int, int> AsnCounts { get; private set; } = new Dictionary<int, int>();

    /// <summary>Country → count (unique IPs).</summary>
    public IReadOnlyDictionary<string, int> CountryCounts { get; private set; } = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);

    /// <summary>Enriched rows.</summary>
    public IReadOnlyList<IpEnrichmentRow> Rows { get; private set; } = Array.Empty<IpEnrichmentRow>();

    /// <summary>Relevant standards for IP enrichment.</summary>
    public IReadOnlyList<StandardReference> References => new[]
    {
        new StandardReference { Title = "DNS - Implementation and Specification", Reference = "RFC 1035", Url = "https://datatracker.ietf.org/doc/html/rfc1035" },
        new StandardReference { Title = "Reverse DNS in IN-ADDR.ARPA", Reference = "RFC 1035", Url = "https://datatracker.ietf.org/doc/html/rfc1035" },
        new StandardReference { Title = "Registration Data Access Protocol (RDAP)", Reference = "RFC 7482", Url = "https://datatracker.ietf.org/doc/html/rfc7482" }
    };

    /// <summary>Assessment collection for report-friendly output.</summary>
    public List<Assessment> Assessments { get; } = new();

    /// <summary>Represents the recommendations value.</summary>
    public IReadOnlyList<RecommendationAdvice> Recommendations => RecommendationEngine.From(Assessments);

    private static void EnsureGeoLoaded()
    {
        if (Interlocked.Exchange(ref _geoLoaded, 1) == 0)
        {
            try { _geo.LoadBuiltinDatabase(clearExisting: true); } catch { }
        }
    }

    /// <summary>
    /// Performs IP enrichment for the specified <paramref name="domain"/> and optional additional IP addresses.
    /// </summary>
    public async Task AnalyzeAsync(
        string domain,
        IEnumerable<string>? additionalIpAddresses = null,
        InternalLogger? logger = null,
        CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(domain))
        {
            throw new ArgumentNullException(nameof(domain));
        }

        Reset();
        Subject = DomainHelper.ValidateIdn(domain);
        EnsureGeoLoaded();

        using var _collector = logger != null ? AssessmentCollector.ForAnalysis(logger, this, category: "IP Enrichment", target: Subject) : null;

        var rawSources = new List<IpEnrichmentSource>(64);
        try
        {
            await AddApexSourcesAsync(Subject!, rawSources, cancellationToken).ConfigureAwait(false);
            if (IncludeMxHostAddresses)
            {
                await AddHostSourcesAsync(Subject!, DnsRecordType.MX, IpEnrichmentSourceKind.Mx, rawSources, cancellationToken).ConfigureAwait(false);
            }
            if (IncludeNsHostAddresses)
            {
                await AddHostSourcesAsync(Subject!, DnsRecordType.NS, IpEnrichmentSourceKind.Ns, rawSources, cancellationToken).ConfigureAwait(false);
            }

            if (additionalIpAddresses != null)
            {
                foreach (var ip in additionalIpAddresses)
                {
                    if (string.IsNullOrWhiteSpace(ip)) continue;
                    rawSources.Add(new IpEnrichmentSource
                    {
                        IpAddress = ip.Trim(),
                        SourceHost = "(input)",
                        SourceKind = IpEnrichmentSourceKind.Custom
                    });
                }
            }
        }
        catch (Exception ex) when (!cancellationToken.IsCancellationRequested)
        {
            QuerySucceeded = false;
            FailureReason = ex.Message;
            logger?.WriteErrorCode(IpEnrichmentCodes.DnsQueryFailed, "IP enrichment discovery failed: {0}", ex.Message);
            return;
        }

        var normalized = NormalizeAndDedupeSources(rawSources);
        if (normalized.Count == 0)
        {
            QuerySucceeded = true;
            UniqueIpCount = 0;
            RowCount = 0;
            logger?.WriteWarningCode(IpEnrichmentCodes.NoIpsFound, "No IP addresses found to enrich.");
            Rows = Array.Empty<IpEnrichmentRow>();
            return;
        }

        var uniqueIpsAll = normalized.Select(s => s.IpAddress).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
        if (MaxUniqueIpsToEnrich > 0 && uniqueIpsAll.Count > MaxUniqueIpsToEnrich)
        {
            ResultsCapped = true;
            uniqueIpsAll = uniqueIpsAll.Take(MaxUniqueIpsToEnrich).ToList();
            var allowed = new HashSet<string>(uniqueIpsAll, StringComparer.OrdinalIgnoreCase);
            normalized = normalized.Where(s => allowed.Contains(s.IpAddress)).ToList();
        }

        UniqueIpCount = uniqueIpsAll.Count;

        var rdapFailures = 0;
        var rdnsFailures = 0;
        var ptrMissing = 0;

        var enriched = new ConcurrentDictionary<string, IpEnrichmentDetails>(StringComparer.OrdinalIgnoreCase);
        var cap = Math.Max(1, MaxParallelism);
        using var gate = new SemaphoreSlim(cap);

        var tasks = uniqueIpsAll.Select(async ip =>
        {
            await gate.WaitAsync(cancellationToken).ConfigureAwait(false);
            try
            {
                var details = await EnrichIpAsync(ip, logger, cancellationToken).ConfigureAwait(false);
                enriched[ip] = details;
                if (!details.RdapSucceeded && details.RdapAttempted) Interlocked.Increment(ref rdapFailures);
                if (!details.ReverseDnsSucceeded && details.ReverseDnsAttempted) Interlocked.Increment(ref rdnsFailures);
                if (details.ReverseDnsSucceeded && details.PtrRecords.Count == 0) Interlocked.Increment(ref ptrMissing);
            }
            finally
            {
                gate.Release();
            }
        }).ToList();

        try
        {
            await Task.WhenAll(tasks).ConfigureAwait(false);
            QuerySucceeded = true;
        }
        catch (OperationCanceledException)
        {
            throw;
        }
        catch (Exception ex)
        {
            QuerySucceeded = false;
            FailureReason = ex.Message;
            logger?.WriteErrorCode(IpEnrichmentCodes.DnsQueryFailed, "IP enrichment failed: {0}", ex.Message);
            return;
        }

        var rows = new List<IpEnrichmentRow>(normalized.Count);
        foreach (var src in normalized)
        {
            if (!enriched.TryGetValue(src.IpAddress, out var d))
            {
                d = new IpEnrichmentDetails { IpAddress = src.IpAddress };
            }

            rows.Add(new IpEnrichmentRow
            {
                IpAddress = src.IpAddress,
                AddressFamily = d.AddressFamily,
                SourceKind = src.SourceKind,
                SourceHost = src.SourceHost,
                Ptr = d.PtrRecords.FirstOrDefault() ?? string.Empty,
                PtrRecords = d.PtrRecords.Count > 0 ? string.Join(", ", d.PtrRecords) : string.Empty,
                Asn = d.Asn,
                AsName = d.AsName ?? string.Empty,
                Cidr = d.Cidr ?? string.Empty,
                Country = d.Country ?? string.Empty,
                Region = d.Region ?? string.Empty,
                CountrySource = d.CountrySource,
                Hosting = d.Hosting == null ? string.Empty : d.Hosting + " · " + d.Hosting.MatchedBy,
                HostingAttribution = d.Hosting,
                City = d.City ?? string.Empty,
                LocationSource = d.LocationSource ?? string.Empty,
                AsnSource = d.AsnSource ?? string.Empty,
                NetworkName = d.NetworkName ?? string.Empty,
                NetworkType = d.NetworkType ?? string.Empty,
                NetworkHolder = d.NetworkHolder ?? string.Empty,
                AbuseEmail = d.AbuseEmail ?? string.Empty,
                Classification = d.Classification
            });
        }

        Rows = rows
            .OrderBy(r => r.SourceKind)
            .ThenBy(r => r.SourceHost, StringComparer.OrdinalIgnoreCase)
            .ThenBy(r => r.IpAddress, StringComparer.OrdinalIgnoreCase)
            .ToList();

        RowCount = Rows.Count;

        // Summaries (unique IPs only)
        var uniqDetails = uniqueIpsAll.Select(ip => enriched.TryGetValue(ip, out var d) ? d : new IpEnrichmentDetails { IpAddress = ip }).ToList();
        Attributions = uniqDetails.SelectMany(static d => d.Attributions).Distinct().ToList();
        AsnCounts = uniqDetails
            .Where(d => d.Asn.HasValue)
            .GroupBy(d => d.Asn!.Value)
            .ToDictionary(g => g.Key, g => g.Count());

        CountryCounts = uniqDetails
            .Where(d => !string.IsNullOrWhiteSpace(d.Country))
            .GroupBy(d => d.Country!, StringComparer.OrdinalIgnoreCase)
            .ToDictionary(g => g.Key, g => g.Count(), StringComparer.OrdinalIgnoreCase);

        DistinctAsnCount = AsnCounts.Count;
        DistinctCountryCount = CountryCounts.Count;

        logger?.WriteInformationCode(IpEnrichmentCodes.ResultsPresent, "Enriched {0} unique IP(s) ({1} row(s)).", UniqueIpCount, RowCount);
        if (ResultsCapped)
        {
            logger?.WriteInformationCode(IpEnrichmentCodes.ResultsCapped, "IP enrichment results capped at {0} unique IP(s).", MaxUniqueIpsToEnrich);
        }
        if (HostsCapped)
        {
            logger?.WriteInformationCode(IpEnrichmentCodes.ResultsCapped, "IP enrichment resolved only the first {0} MX or NS host(s).", MaxHostsPerKind);
        }
        if (rdapFailures > 0)
        {
            logger?.WriteWarningCode(IpEnrichmentCodes.RdapLookupFailed, "{0} RDAP lookup(s) failed.", rdapFailures);
        }
        if (rdnsFailures > 0)
        {
            logger?.WriteWarningCode(IpEnrichmentCodes.ReverseDnsFailed, "{0} reverse DNS lookup(s) failed.", rdnsFailures);
        }
        if (ptrMissing > 0)
        {
            logger?.WriteWarningCode(IpEnrichmentCodes.PtrMissing, "{0} IP(s) have no PTR record.", ptrMissing);
        }

        const int highAsnThreshold = 10;
        if (DistinctAsnCount >= highAsnThreshold)
        {
            logger?.WriteWarningCode(IpEnrichmentCodes.HighAsnDiversity, "High ASN diversity observed ({0} ASNs).", DistinctAsnCount);
        }
    }

    private void Reset()
    {
        Subject = null;
        ResultsCapped = false;
        HostsCapped = false;
        DiscoveryIncomplete = false;
        QuerySucceeded = false;
        FailureReason = null;
        UniqueIpCount = 0;
        RowCount = 0;
        DistinctAsnCount = 0;
        DistinctCountryCount = 0;
        AsnCounts = new Dictionary<int, int>();
        CountryCounts = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
        Rows = Array.Empty<IpEnrichmentRow>();
        Attributions = Array.Empty<IpDataAttribution>();
        Assessments.Clear();
    }

    private async Task<DnsAnswer[]> QueryDnsAsync(string name, DnsRecordType type, CancellationToken ct)
    {
        if (QueryOverride != null)
        {
            return await QueryOverride(name, type, ct).ConfigureAwait(false);
        }

        return await DnsConfiguration.QueryDNS(name, type, cancellationToken: ct).ConfigureAwait(false);
    }

    // Lookups that find the addresses: a failed one means the address set may be incomplete, which an empty answer
    // alone cannot tell apart from a host that has no addresses.
    private async Task<DnsAnswer[]> QueryDiscoveryAsync(string name, DnsRecordType type, CancellationToken ct)
    {
        if (QueryOverride != null)
        {
            return await QueryOverride(name, type, ct).ConfigureAwait(false);
        }

        DnsResponse response = await DnsConfiguration.QueryDNSResponse(name, type, cancellationToken: ct).ConfigureAwait(false);
        if (!string.IsNullOrEmpty(response.Error) || response.Status != DnsResponseCode.NoError && response.Status != DnsResponseCode.NXDomain)
        {
            DiscoveryIncomplete = true;
        }
        return response.Answers ?? Array.Empty<DnsAnswer>();
    }

    private async Task AddApexSourcesAsync(string domain, List<IpEnrichmentSource> sources, CancellationToken ct)
    {
        var a = await QueryDiscoveryAsync(domain, DnsRecordType.A, ct).ConfigureAwait(false);
        var aaaa = await QueryDiscoveryAsync(domain, DnsRecordType.AAAA, ct).ConfigureAwait(false);

        foreach (var ans in a.Concat(aaaa))
        {
            var ip = (ans.Data ?? ans.DataRaw ?? string.Empty).Trim();
            if (string.IsNullOrWhiteSpace(ip)) continue;
            sources.Add(new IpEnrichmentSource
            {
                IpAddress = ip,
                SourceHost = domain,
                SourceKind = IpEnrichmentSourceKind.Apex
            });
        }
    }

    private async Task AddHostSourcesAsync(string domain, DnsRecordType type, IpEnrichmentSourceKind kind, List<IpEnrichmentSource> sources, CancellationToken ct)
    {
        var answers = await QueryDiscoveryAsync(domain, type, ct).ConfigureAwait(false);
        var hosts = new List<string>();
        foreach (var a in answers)
        {
            var raw = (a.Data ?? a.DataRaw ?? string.Empty).Trim();
            if (string.IsNullOrWhiteSpace(raw)) continue;
            var host = type == DnsRecordType.MX ? ParseMxTarget(raw) : raw.TrimEnd('.');
            if (string.IsNullOrWhiteSpace(host)) continue;
            if (host == ".") continue;
            if (hosts.Contains(host, StringComparer.OrdinalIgnoreCase)) continue;
            // Capped only when a further distinct host exists; exactly the limit is still the whole set.
            if (MaxHostsPerKind > 0 && hosts.Count >= MaxHostsPerKind)
            {
                HostsCapped = true;
                break;
            }
            hosts.Add(host);
        }

        foreach (var host in hosts)
        {
            var a = await QueryDiscoveryAsync(host, DnsRecordType.A, ct).ConfigureAwait(false);
            var aaaa = await QueryDiscoveryAsync(host, DnsRecordType.AAAA, ct).ConfigureAwait(false);
            foreach (var ans in a.Concat(aaaa))
            {
                var ip = (ans.Data ?? ans.DataRaw ?? string.Empty).Trim();
                if (string.IsNullOrWhiteSpace(ip)) continue;
                sources.Add(new IpEnrichmentSource
                {
                    IpAddress = ip,
                    SourceHost = host,
                    SourceKind = kind
                });
            }
        }
    }

    private static string ParseMxTarget(string data)
    {
        var parts = data.Split(new[] { ' ' }, 2, StringSplitOptions.RemoveEmptyEntries);
        if (parts.Length == 2)
        {
            return parts[1].Trim().TrimEnd('.');
        }
        return data.Trim().TrimEnd('.');
    }

    private static List<IpEnrichmentSource> NormalizeAndDedupeSources(List<IpEnrichmentSource> sources)
    {
        var list = new List<IpEnrichmentSource>(sources.Count);
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        foreach (var s in sources)
        {
            if (s == null) continue;
            var ipRaw = (s.IpAddress ?? string.Empty).Trim();
            if (string.IsNullOrWhiteSpace(ipRaw)) continue;
            if (!TryNormalizeIp(ipRaw, out _, out var canonical)) continue;

            var host = (s.SourceHost ?? string.Empty).Trim().TrimEnd('.');
            var kind = s.SourceKind;
            var key = canonical + "|" + kind + "|" + host;
            if (!seen.Add(key)) continue;

            list.Add(new IpEnrichmentSource
            {
                IpAddress = canonical,
                SourceHost = host,
                SourceKind = kind
            });
        }

        return list;
    }

    private static bool TryNormalizeIp(string value, out IPAddress ipAddress, out string canonical)
    {
        canonical = string.Empty;
        if (!IPAddress.TryParse(value, out var parsed) || parsed == null)
        {
            ipAddress = IPAddress.None;
            return false;
        }

        ipAddress = parsed.IsIPv4MappedToIPv6 ? parsed.MapToIPv4() : parsed;

        canonical = ipAddress.AddressFamily == AddressFamily.InterNetworkV6
            ? IPAddress.Parse(ipAddress.ToString()).ToString()
            : ipAddress.ToString();

        return true;
    }

    private sealed class IpEnrichmentDetails
    {
        public string IpAddress { get; init; } = string.Empty;
        public IpAddressFamilyKind AddressFamily { get; init; } = IpAddressFamilyKind.Unknown;
        public List<string> PtrRecords { get; init; } = new();
        public int? Asn { get; init; }
        public string? AsName { get; init; }
        public string? Cidr { get; init; }
        public string? Country { get; init; }
        public string? Region { get; init; }
        public IpCountrySource CountrySource { get; init; }
        public HostingAttribution? Hosting { get; init; }
        public string? City { get; init; }
        public string? LocationSource { get; init; }
        public string? AsnSource { get; init; }
        public string? NetworkName { get; init; }
        public string? NetworkType { get; init; }
        public string? NetworkHolder { get; init; }
        public string? AbuseEmail { get; init; }
        public IpNetworkClassification? Classification { get; init; }
        public IReadOnlyList<IpDataAttribution> Attributions { get; init; } = Array.Empty<IpDataAttribution>();
        public bool ReverseDnsAttempted { get; init; }
        public bool ReverseDnsSucceeded { get; init; }
        public bool RdapAttempted { get; init; }
        public bool RdapSucceeded { get; init; }
    }

    private async Task<IpEnrichmentDetails> EnrichIpAsync(string ip, InternalLogger? logger, CancellationToken ct)
    {
        if (!TryNormalizeIp(ip, out var parsed, out var canonical))
        {
            return new IpEnrichmentDetails { IpAddress = ip };
        }

        var family = parsed.AddressFamily == AddressFamily.InterNetworkV6 ? IpAddressFamilyKind.IPv6 : IpAddressFamilyKind.IPv4;

        var ptrRecords = new List<string>();
        bool rdnsAttempted = true;
        bool rdnsOk = false;
        try
        {
            var ptrName = parsed.ToPtrFormat() + (family == IpAddressFamilyKind.IPv6 ? ".ip6.arpa" : ".in-addr.arpa");
            var ptrAnswers = await QueryDnsAsync(ptrName, DnsRecordType.PTR, ct).ConfigureAwait(false);
            foreach (var a in ptrAnswers)
            {
                var raw = (a.Data ?? a.DataRaw ?? string.Empty).Trim().TrimEnd('.');
                if (string.IsNullOrWhiteSpace(raw)) continue;
                if (!ptrRecords.Contains(raw, StringComparer.OrdinalIgnoreCase))
                {
                    ptrRecords.Add(raw);
                }
            }
            rdnsOk = true;
        }
        catch (Exception ex) when (!ct.IsCancellationRequested)
        {
            logger?.WriteVerbose("PTR lookup failed for {0}: {1}", canonical, ex.Message);
        }

        IpIntelligenceResult? intelligence = null;
        GeoLocationInfo? geo = null;
        if (IpIntelligence != null)
        {
            try
            {
                intelligence = await IpIntelligence.LookupAsync(parsed, ct).ConfigureAwait(false);
                foreach (var error in intelligence.Errors)
                {
                    logger?.WriteVerbose("IP intelligence lookup for {0}: {1}", canonical, error);
                }
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested)
            {
                throw;
            }
            catch (Exception ex)
            {
                logger?.WriteVerbose("IP intelligence lookup failed for {0}: {1}", canonical, ex.Message);
            }
        }
        else
        {
            try
            {
                geo = _geo.Lookup(canonical);
            }
            catch
            {
            }
        }

        RdapIpNetwork? rdap = null;
        int? asn = null;
        string? asName = null;
        bool rdapAttempted = true;
        bool rdapOk = false;
        try
        {
            rdap = await QueryRdapIpAsync(canonical, ct).ConfigureAwait(false);
            if (rdap != null)
            {
                (asn, asName) = TryExtractAsn(rdap);
            }
            rdapOk = true;
        }
        catch (Exception ex) when (!ct.IsCancellationRequested)
        {
            logger?.WriteVerbose("RDAP lookup failed for {0}: {1}", canonical, ex.Message);
        }

        // Location: the configured providers, then the bundled sample, then the country the network is registered in.
        string? country = null, region = null, city = null, locationSource = null;
        var countrySource = IpCountrySource.None;
        if (!string.IsNullOrEmpty(intelligence?.CountryCode))
        {
            country = intelligence!.CountryCode;
            region = intelligence.Region;
            city = intelligence.City;
            locationSource = intelligence.LocationSource;
            countrySource = intelligence.LocationBasis == IpLocationBasis.Registration ? IpCountrySource.RdapRegistration : IpCountrySource.GeoIp;
        }
        else if (!string.IsNullOrWhiteSpace(geo?.Country))
        {
            country = geo!.Country;
            region = geo.Region;
            locationSource = geo.Source;
            countrySource = IpCountrySource.GeoIp;
        }
        if (string.IsNullOrWhiteSpace(country) && !string.IsNullOrWhiteSpace(rdap?.Country))
        {
            country = rdap!.Country;
            locationSource = "RDAP registration";
            countrySource = IpCountrySource.RdapRegistration;
        }

        string? asnSource = asn.HasValue ? "RDAP registration" : null;
        int? rdapAsn = asn;
        if (intelligence?.Asn != null)
        {
            // A name found earlier belongs to the AS reported then; keep it only when it is the same AS.
            asName = intelligence.AsOrganization.Length > 0 ? intelligence.AsOrganization : asn == intelligence.Asn ? asName : null;
            asn = intelligence.Asn;
            asnSource = intelligence.AsnSource;
        }

        var hosting = (HostingRanges ?? HostingRangeCatalog.Default).Match(canonical, asn);
        var holder = rdap?.Registrant?.Contact;
        string? holderName = holder == null ? null : holder.Organization.Length > 0 ? holder.Organization : holder.Name;
        var classification = (NetworkClassifier ?? IpNetworkClassifier.Default).Classify(new IpNetworkClassificationInput
        {
            Hosting = hosting,
            Asn = asn,
            AsOrganization = asName,
            NetworkName = rdap?.Name,
            NetworkType = rdap?.Type,
            Organization = holderName
        });

        var attributions = new List<IpDataAttribution>();
        if (intelligence != null)
        {
            attributions.AddRange(intelligence.Attributions);
        }
        if (rdap != null && !attributions.Contains(IpDataAttribution.Rdap))
        {
            attributions.Add(IpDataAttribution.Rdap);
        }

        return new IpEnrichmentDetails
        {
            IpAddress = canonical,
            AddressFamily = family,
            PtrRecords = ptrRecords,
            Asn = asn,
            // Without an AS organisation the RDAP network name is the closest description of who runs the address,
            // as long as the AS is the one RDAP reported.
            AsName = string.IsNullOrWhiteSpace(asName) && asn == rdapAsn ? rdap?.Name : asName,
            Cidr = rdap?.Cidr,
            Country = country,
            Region = region,
            City = city,
            CountrySource = countrySource,
            LocationSource = locationSource,
            AsnSource = asnSource,
            Hosting = hosting,
            NetworkName = rdap?.Name,
            NetworkType = rdap?.Type,
            NetworkHolder = holderName,
            AbuseEmail = rdap?.AbuseContact?.Email,
            Classification = classification,
            Attributions = attributions,
            ReverseDnsAttempted = rdnsAttempted,
            ReverseDnsSucceeded = rdnsOk,
            RdapAttempted = rdapAttempted,
            RdapSucceeded = rdapOk
        };
    }

    private async Task<RdapIpNetwork?> QueryRdapIpAsync(string ipOrCidr, CancellationToken ct)
    {
        if (RdapQueryOverride != null)
        {
            return await RdapQueryOverride(ipOrCidr, ct).ConfigureAwait(false);
        }

        return await RdapClient.GetIp(ipOrCidr, ct).ConfigureAwait(false);
    }

    private static (int? Asn, string? AsName) TryExtractAsn(RdapIpNetwork rdap)
    {
        if (rdap == null || rdap.Entities == null || rdap.Entities.Length == 0)
        {
            return (null, null);
        }

        foreach (var ent in rdap.Entities)
        {
            var handle = ent?.Handle ?? string.Empty;
            if (!handle.StartsWith("AS", StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            int? asn = null;
            if (int.TryParse(handle.TrimStart('A', 'S', 'a', 's'), out var a))
            {
                asn = a;
            }

            string? asName = null;
            try
            {
                if (ent?.VcardArray.HasValue == true && ent.VcardArray.Value.ValueKind == JsonValueKind.Array && ent.VcardArray.Value.GetArrayLength() > 1)
                {
                    foreach (var card in ent.VcardArray.Value[1].EnumerateArray())
                    {
                        if (card.GetArrayLength() > 3 && string.Equals(card[0].GetString(), "fn", StringComparison.OrdinalIgnoreCase))
                        {
                            asName = card[3].GetString();
                            break;
                        }
                    }
                }
            }
            catch
            {
            }

            return (asn, asName);
        }

        return (null, null);
    }
}
