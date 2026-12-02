namespace DomainDetective;

using System;
using System.Globalization;
using System.IO;
using System.Net;
using System.Net.Http;
using System.Net.Sockets;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using DomainDetective.IpIntelligence;

/// <summary>Settings for <see cref="RdapClient"/>.</summary>
public sealed class RdapClientOptions
{
    /// <summary>
    /// Server used when bootstrap is off or finds no registry, or a local folder of JSON files.
    /// Defaults to <c>https://rdap.org</c>.
    /// </summary>
    public string? BaseUrl { get; set; }

    /// <summary>
    /// When true (the default), domain, address and AS lookups go straight to the responsible registry found in the
    /// IANA bootstrap files, falling back to <see cref="BaseUrl"/>.
    /// </summary>
    public bool UseBootstrap { get; set; } = true;

    /// <summary>Bootstrap data to use. Defaults to <see cref="RdapBootstrap.Shared"/>.</summary>
    public RdapBootstrap? Bootstrap { get; set; }

    /// <summary>
    /// Cache for IP network and autonomous-system responses. Defaults to a new <see cref="RdapMemoryCache"/>;
    /// set to null to turn caching off.
    /// </summary>
    public IRdapCache? Cache { get; set; } = new RdapMemoryCache();

    /// <summary>How long a cached response is used before it is fetched again. Defaults to 30 days.</summary>
    public TimeSpan CacheTtl { get; set; } = TimeSpan.FromDays(30);

    /// <summary>HTTP client used for requests. Defaults to <see cref="SharedHttpClient.Instance"/>.</summary>
    public HttpClient? HttpClient { get; set; }

    /// <summary>Per-server request limits. Defaults to <see cref="RdapRateLimiter.Shared"/>.</summary>
    public RdapRateLimiter? RateLimiter { get; set; }
}

/// <summary>
/// Provides methods for querying RDAP resources.
/// </summary>
public sealed class RdapClient
{
    private const string DefaultBaseUrl = "https://rdap.org";
    private readonly bool _useBootstrap;
    private readonly RdapBootstrap _bootstrap;
    private readonly HttpClient _http;
    private readonly RdapRateLimiter _limiter;

    /// <summary>Base URL of the RDAP service.</summary>
    public string BaseUrl { get; }

    /// <summary>Cache for IP network and autonomous-system responses, or null when caching is off.</summary>
    public IRdapCache? Cache { get; }

    /// <summary>How long a cached response is used before it is fetched again.</summary>
    public TimeSpan CacheTtl { get; }

    /// <summary>
    /// Initializes a new instance of the <see cref="RdapClient"/> class.
    /// </summary>
    /// <param name="baseUrl">
    /// Service endpoint or local folder. When omitted, lookups use the IANA bootstrap and fall back to rdap.org;
    /// an explicit endpoint is always queried directly.
    /// </param>
    public RdapClient(string? baseUrl = null)
        : this(new RdapClientOptions { BaseUrl = baseUrl, UseBootstrap = string.IsNullOrWhiteSpace(baseUrl) })
    {
    }

    /// <summary>Initializes a new instance of the <see cref="RdapClient"/> class with explicit settings.</summary>
    /// <param name="options">Client settings.</param>
    public RdapClient(RdapClientOptions options)
    {
        if (options == null) throw new ArgumentNullException(nameof(options));
        BaseUrl = string.IsNullOrWhiteSpace(options.BaseUrl) ? DefaultBaseUrl : options.BaseUrl!.TrimEnd('/');
        _useBootstrap = options.UseBootstrap;
        _bootstrap = options.Bootstrap ?? RdapBootstrap.Shared;
        _http = options.HttpClient ?? SharedHttpClient.Instance;
        _limiter = options.RateLimiter ?? RdapRateLimiter.Shared;
        Cache = options.Cache;
        CacheTtl = options.CacheTtl;
    }

    private bool IsRemote => BaseUrl.StartsWith("http", StringComparison.OrdinalIgnoreCase);

    private async Task<T?> QueryAsync<T>(string path, RdapBootstrapRegistry? registry, string key, CancellationToken ct)
    {
        if (!IsRemote)
        {
            string basePath = BaseUrl.StartsWith("file://", StringComparison.OrdinalIgnoreCase)
                ? new Uri(BaseUrl).LocalPath
                : BaseUrl;
            string file = BuildLocalFilePath(basePath, path);
            ct.ThrowIfCancellationRequested();
            string json = File.ReadAllText(file);
            ct.ThrowIfCancellationRequested();
            return JsonSerializer.Deserialize<T>(json, RdapJson.Options);
        }

        string serviceUrl = BaseUrl + "/";
        if (_useBootstrap && registry.HasValue)
        {
            serviceUrl = await _bootstrap.FindServiceUrlAsync(registry.Value, key, ct).ConfigureAwait(false) ?? serviceUrl;
        }
        string networkJson = await _limiter.GetStringAsync(_http, serviceUrl + path, ct).ConfigureAwait(false);
        return JsonSerializer.Deserialize<T>(networkJson, RdapJson.Options);
    }

    private async Task<(T? Value, string? Json)> QueryWithJsonAsync<T>(string path, RdapBootstrapRegistry registry, string key, CancellationToken ct)
    {
        string serviceUrl = BaseUrl + "/";
        if (_useBootstrap)
        {
            serviceUrl = await _bootstrap.FindServiceUrlAsync(registry, key, ct).ConfigureAwait(false) ?? serviceUrl;
        }
        string json = await _limiter.GetStringAsync(_http, serviceUrl + path, ct).ConfigureAwait(false);
        return (JsonSerializer.Deserialize<T>(json, RdapJson.Options), json);
    }

    private bool IsFresh(RdapCacheEntry? entry) =>
        entry != null && entry.Json.Length > 0 && DateTimeOffset.UtcNow - entry.RetrievedUtc < CacheTtl;

    private static string BuildResourcePath(string resourceType, string identifier)
    {
        if (string.Equals(resourceType, "ip", StringComparison.OrdinalIgnoreCase))
        {
            return $"{resourceType}/{identifier ?? string.Empty}";
        }

        return $"{resourceType}/{Uri.EscapeDataString(identifier ?? string.Empty)}";
    }

    private static string BuildLocalFilePath(string basePath, string path)
    {
        var separatorIndex = path.IndexOf('/');
        if (separatorIndex <= 0 || separatorIndex == path.Length - 1)
        {
            return Path.Combine(basePath, path + ".json");
        }

        var resourceType = path.Substring(0, separatorIndex);
        var identifier = path.Substring(separatorIndex + 1);
        return Path.Combine(basePath, resourceType, Uri.EscapeDataString(identifier) + ".json");
    }

    /// <summary>Queries domain information.</summary>
    public Task<RdapDomain?> QueryDomainAsync(string domain, CancellationToken ct = default)
        => QueryAsync<RdapDomain>(BuildResourcePath("domain", domain), RdapBootstrapRegistry.Dns, domain, ct);

    /// <summary>Queries domain information.</summary>
    public Task<RdapDomain?> GetDomain(string domain, CancellationToken ct = default)
        => QueryDomainAsync(domain, ct);

    /// <summary>Queries top-level domain information.</summary>
    public Task<RdapDomain?> QueryTldAsync(string tld, CancellationToken ct = default)
        => QueryDomainAsync(tld, ct);

    /// <summary>Queries top-level domain information.</summary>
    public Task<RdapDomain?> GetTld(string tld, CancellationToken ct = default)
        => QueryTldAsync(tld, ct);

    /// <summary>
    /// Queries IP network information. A response is cached for its whole address range, so later lookups of any
    /// address in the same network within <see cref="CacheTtl"/> are answered without a request.
    /// </summary>
    public async Task<RdapIpNetwork?> QueryIpAsync(string ipOrCidr, CancellationToken ct = default)
    {
        string path = BuildResourcePath("ip", ipOrCidr);
        string addressText = (ipOrCidr ?? string.Empty).Split('/')[0].Trim();
        IPAddress.TryParse(addressText, out IPAddress? address);
        if (address != null && address.IsIPv4MappedToIPv6) address = address.MapToIPv4();
        RdapBootstrapRegistry registry = address?.AddressFamily == AddressFamily.InterNetworkV6 ? RdapBootstrapRegistry.Ipv6 : RdapBootstrapRegistry.Ipv4;

        if (!IsRemote)
        {
            return await QueryAsync<RdapIpNetwork>(path, registry, addressText, ct).ConfigureAwait(false);
        }

        bool singleAddress = address != null && ipOrCidr!.IndexOf('/') < 0;
        if (Cache != null && singleAddress)
        {
            RdapCacheEntry? cached = Cache.FindNetwork(address!);
            if (IsFresh(cached))
            {
                return JsonSerializer.Deserialize<RdapIpNetwork>(cached!.Json, RdapJson.Options);
            }
        }

        var (network, json) = await QueryWithJsonAsync<RdapIpNetwork>(path, registry, addressText, ct).ConfigureAwait(false);
        if (Cache != null && network != null && json != null && TryGetRange(network, out string first, out string last))
        {
            Cache.Store(new RdapCacheEntry { Kind = RdapCacheKind.IpNetwork, First = first, Last = last, Json = json, RetrievedUtc = DateTimeOffset.UtcNow });
        }
        return network;
    }

    /// <summary>Queries IP network information.</summary>
    public Task<RdapIpNetwork?> GetIp(string ipOrCidr, CancellationToken ct = default)
        => QueryIpAsync(ipOrCidr, ct);

    /// <summary>Queries autonomous system information. Responses are cached for <see cref="CacheTtl"/>.</summary>
    public async Task<RdapAutnum?> QueryAutnumAsync(string asNumber, CancellationToken ct = default)
    {
        string digits = (asNumber ?? string.Empty).Trim();
        if (digits.StartsWith("AS", StringComparison.OrdinalIgnoreCase)) digits = digits.Substring(2);
        string path = BuildResourcePath("autnum", digits);

        if (!IsRemote)
        {
            return await QueryAsync<RdapAutnum>(path, RdapBootstrapRegistry.Asn, digits, ct).ConfigureAwait(false);
        }

        bool numeric = long.TryParse(digits, NumberStyles.None, CultureInfo.InvariantCulture, out long asn);
        if (Cache != null && numeric)
        {
            RdapCacheEntry? cached = Cache.FindAutnum(asn);
            if (IsFresh(cached))
            {
                return JsonSerializer.Deserialize<RdapAutnum>(cached!.Json, RdapJson.Options);
            }
        }

        var (autnum, json) = await QueryWithJsonAsync<RdapAutnum>(path, RdapBootstrapRegistry.Asn, digits, ct).ConfigureAwait(false);
        if (Cache != null && autnum != null && json != null && numeric)
        {
            long first = autnum.Start ?? asn;
            long last = autnum.End ?? first;
            if (asn < first || asn > last) first = last = asn;
            Cache.Store(new RdapCacheEntry
            {
                Kind = RdapCacheKind.Autnum,
                First = first.ToString(CultureInfo.InvariantCulture),
                Last = last.ToString(CultureInfo.InvariantCulture),
                Json = json,
                RetrievedUtc = DateTimeOffset.UtcNow
            });
        }
        return autnum;
    }

    /// <summary>Queries autonomous system information.</summary>
    public Task<RdapAutnum?> GetAutnum(string asNumber, CancellationToken ct = default)
        => QueryAutnumAsync(asNumber, ct);

    /// <summary>Queries entity information.</summary>
    public Task<RdapEntity?> QueryEntityAsync(string handle, CancellationToken ct = default)
        => QueryAsync<RdapEntity>(BuildResourcePath("entity", handle), null, handle, ct);

    /// <summary>Queries entity information.</summary>
    public Task<RdapEntity?> GetEntity(string handle, CancellationToken ct = default)
        => QueryEntityAsync(handle, ct);

    /// <summary>Queries registrar information.</summary>
    public Task<RdapEntity?> QueryRegistrarAsync(string handle, CancellationToken ct = default)
        => QueryEntityAsync(handle, ct);

    /// <summary>Gets registrar.</summary>
    public Task<RdapEntity?> GetRegistrar(string handle, CancellationToken ct = default)
        => QueryRegistrarAsync(handle, ct);

    /// <summary>Queries nameserver information.</summary>
    public Task<RdapNameserver?> QueryNameserverAsync(string host, CancellationToken ct = default)
        => QueryAsync<RdapNameserver>(BuildResourcePath("nameserver", host), RdapBootstrapRegistry.Dns, host, ct);

    /// <summary>Gets nameserver.</summary>
    public Task<RdapNameserver?> GetNameserver(string host, CancellationToken ct = default)
        => QueryNameserverAsync(host, ct);

    private static bool TryGetRange(RdapIpNetwork network, out string first, out string last)
    {
        first = last = string.Empty;
        if (IPAddress.TryParse(network.StartAddress ?? string.Empty, out IPAddress? start) &&
            IPAddress.TryParse(network.EndAddress ?? string.Empty, out IPAddress? end) &&
            start.AddressFamily == end.AddressFamily)
        {
            first = start.ToString();
            last = end.ToString();
            return true;
        }
        string? cidr = network.Cidr?.Split(',')[0].Trim();
        if (IpNumber.TryParseCidr(cidr, out var low, out var high))
        {
            first = low.ToString();
            last = high.ToString();
            return true;
        }
        return false;
    }
}
