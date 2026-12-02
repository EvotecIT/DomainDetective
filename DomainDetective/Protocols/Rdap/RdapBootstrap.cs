namespace DomainDetective;

using DomainDetective.IpIntelligence;
using System;
using System.Collections.Generic;
using System.Globalization;
using System.Net.Http;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;

/// <summary>The IANA RDAP bootstrap registries (RFC 9224).</summary>
public enum RdapBootstrapRegistry
{
    /// <summary>Top-level domains (<c>dns.json</c>).</summary>
    Dns,
    /// <summary>IPv4 address space (<c>ipv4.json</c>).</summary>
    Ipv4,
    /// <summary>IPv6 address space (<c>ipv6.json</c>).</summary>
    Ipv6,
    /// <summary>Autonomous system numbers (<c>asn.json</c>).</summary>
    Asn
}

/// <summary>
/// Finds the authoritative RDAP server for a domain, address or autonomous system from the IANA bootstrap files.
/// Each registry is downloaded on first use, kept in memory and downloaded again after <see cref="RefreshInterval"/>.
/// A failed download is retried after <see cref="RetryAfterFailure"/>, so a lookup falls back to the client's base
/// URL instead of waiting on IANA every time.
/// </summary>
public sealed class RdapBootstrap
{
    private readonly object _sync = new();
    private readonly Dictionary<RdapBootstrapRegistry, ServiceTable> _tables = new();
    private readonly Dictionary<RdapBootstrapRegistry, DateTimeOffset> _failures = new();
    private readonly SemaphoreSlim _refresh = new(1, 1);

    /// <summary>Bootstrap shared by every <see cref="RdapClient"/> that does not supply its own.</summary>
    public static RdapBootstrap Shared { get; } = new();

    /// <summary>Location of the bootstrap files. Defaults to <c>https://data.iana.org/rdap/</c>.</summary>
    public string BaseUrl { get; set; } = "https://data.iana.org/rdap/";

    /// <summary>How long a downloaded registry is used before it is downloaded again. Defaults to one day.</summary>
    public TimeSpan RefreshInterval { get; set; } = TimeSpan.FromDays(1);

    /// <summary>How long to wait before trying again after a failed download. Defaults to ten minutes.</summary>
    public TimeSpan RetryAfterFailure { get; set; } = TimeSpan.FromMinutes(10);

    /// <summary>HTTP client used for downloads. Defaults to <see cref="SharedHttpClient.Instance"/>.</summary>
    public HttpClient? HttpClient { get; set; }

    /// <summary>
    /// Loads a registry from bootstrap JSON, for example a copy the caller stored earlier. The registry is then
    /// treated as retrieved at <paramref name="retrievedUtc"/> (now when omitted).
    /// </summary>
    /// <param name="registry">Registry the JSON describes.</param>
    /// <param name="json">Contents of the IANA bootstrap file.</param>
    /// <param name="retrievedUtc">When the JSON was downloaded.</param>
    public void Load(RdapBootstrapRegistry registry, string json, DateTimeOffset? retrievedUtc = null)
    {
        ServiceTable table = ServiceTable.Parse(registry, json, retrievedUtc ?? DateTimeOffset.UtcNow);
        lock (_sync)
        {
            _tables[registry] = table;
            _failures.Remove(registry);
        }
    }

    /// <summary>Downloads a registry now, replacing the loaded copy when the download parses.</summary>
    /// <param name="registry">Registry to download.</param>
    /// <param name="cancellationToken">Cancellation token.</param>
    public async Task RefreshAsync(RdapBootstrapRegistry registry, CancellationToken cancellationToken = default)
    {
        string url = BaseUrl.TrimEnd('/') + "/" + FileName(registry);
        HttpClient client = HttpClient ?? SharedHttpClient.Instance;
        using HttpResponseMessage response = await client.GetAsync(url, cancellationToken).ConfigureAwait(false);
        response.EnsureSuccessStatusCode();
        string json = await response.Content.ReadAsStringAsync().ConfigureAwait(false);
        Load(registry, json);
    }

    /// <summary>
    /// Returns the RDAP base URL (ending with <c>/</c>) responsible for <paramref name="key"/>, downloading the
    /// registry when it is missing or stale. Returns null when no service matches or the registry is unavailable.
    /// </summary>
    /// <param name="registry">Registry to search.</param>
    /// <param name="key">A domain name, IP address or AS number (with or without the <c>AS</c> prefix).</param>
    /// <param name="cancellationToken">Cancellation token.</param>
    public async Task<string?> FindServiceUrlAsync(RdapBootstrapRegistry registry, string key, CancellationToken cancellationToken = default)
    {
        if (NeedsRefresh(registry))
        {
            await _refresh.WaitAsync(cancellationToken).ConfigureAwait(false);
            try
            {
                if (NeedsRefresh(registry))
                {
                    try
                    {
                        await RefreshAsync(registry, cancellationToken).ConfigureAwait(false);
                    }
                    catch (Exception ex) when (ex is HttpRequestException || ex is JsonException || ex is FormatException || ex is TaskCanceledException && !cancellationToken.IsCancellationRequested)
                    {
                        lock (_sync)
                        {
                            _failures[registry] = DateTimeOffset.UtcNow;
                        }
                    }
                }
            }
            finally
            {
                _refresh.Release();
            }
        }
        return FindServiceUrl(registry, key);
    }

    /// <summary>Returns the RDAP base URL for <paramref name="key"/> from the loaded registry, without downloading.</summary>
    /// <param name="registry">Registry to search.</param>
    /// <param name="key">A domain name, IP address or AS number.</param>
    public string? FindServiceUrl(RdapBootstrapRegistry registry, string key)
    {
        ServiceTable? table;
        lock (_sync)
        {
            _tables.TryGetValue(registry, out table);
        }
        return table?.Find(key);
    }

    private bool NeedsRefresh(RdapBootstrapRegistry registry)
    {
        lock (_sync)
        {
            DateTimeOffset now = DateTimeOffset.UtcNow;
            if (_failures.TryGetValue(registry, out DateTimeOffset failed) && now - failed < RetryAfterFailure)
            {
                return false;
            }
            return !_tables.TryGetValue(registry, out ServiceTable? table) || now - table.RetrievedUtc >= RefreshInterval;
        }
    }

    private static string FileName(RdapBootstrapRegistry registry) => registry switch
    {
        RdapBootstrapRegistry.Dns => "dns.json",
        RdapBootstrapRegistry.Ipv4 => "ipv4.json",
        RdapBootstrapRegistry.Ipv6 => "ipv6.json",
        _ => "asn.json"
    };

    private sealed class ServiceTable
    {
        private readonly RdapBootstrapRegistry _registry;
        private readonly Dictionary<string, string> _labels = new(StringComparer.OrdinalIgnoreCase);
        private readonly List<(IpNumber First, IpNumber Last, int Prefix, string Url)> _prefixes = new();
        private readonly List<(long First, long Last, string Url)> _numbers = new();

        private ServiceTable(RdapBootstrapRegistry registry, DateTimeOffset retrievedUtc)
        {
            _registry = registry;
            RetrievedUtc = retrievedUtc;
        }

        internal DateTimeOffset RetrievedUtc { get; }

        internal static ServiceTable Parse(RdapBootstrapRegistry registry, string json, DateTimeOffset retrievedUtc)
        {
            if (string.IsNullOrWhiteSpace(json))
            {
                throw new FormatException("RDAP bootstrap JSON is empty.");
            }
            var table = new ServiceTable(registry, retrievedUtc);
            using JsonDocument document = JsonDocument.Parse(json);
            if (document.RootElement.ValueKind != JsonValueKind.Object ||
                !document.RootElement.TryGetProperty("services", out JsonElement services) || services.ValueKind != JsonValueKind.Array)
            {
                throw new FormatException("RDAP bootstrap JSON has no services array.");
            }
            foreach (JsonElement service in services.EnumerateArray())
            {
                if (service.ValueKind != JsonValueKind.Array || service.GetArrayLength() < 2)
                {
                    continue;
                }
                string? url = PickUrl(service[1]);
                if (url == null || service[0].ValueKind != JsonValueKind.Array)
                {
                    continue;
                }
                foreach (JsonElement entry in service[0].EnumerateArray())
                {
                    if (entry.ValueKind == JsonValueKind.String)
                    {
                        table.Add(entry.GetString() ?? string.Empty, url);
                    }
                }
            }
            return table;
        }

        private static string? PickUrl(JsonElement urls)
        {
            if (urls.ValueKind != JsonValueKind.Array)
            {
                return null;
            }
            string? fallback = null;
            foreach (JsonElement item in urls.EnumerateArray())
            {
                string url = item.ValueKind == JsonValueKind.String ? item.GetString() ?? string.Empty : string.Empty;
                if (url.Length == 0)
                {
                    continue;
                }
                if (!url.EndsWith("/", StringComparison.Ordinal))
                {
                    url += "/";
                }
                if (url.StartsWith("https://", StringComparison.OrdinalIgnoreCase))
                {
                    return url;
                }
                fallback ??= url;
            }
            return fallback;
        }

        private void Add(string entry, string url)
        {
            entry = entry.Trim();
            switch (_registry)
            {
                case RdapBootstrapRegistry.Dns:
                    _labels[entry.TrimEnd('.')] = url;
                    break;
                case RdapBootstrapRegistry.Asn:
                    string[] bounds = entry.Split('-');
                    if (long.TryParse(bounds[0], NumberStyles.None, CultureInfo.InvariantCulture, out long first))
                    {
                        long last = first;
                        if (bounds.Length == 2 && !long.TryParse(bounds[1], NumberStyles.None, CultureInfo.InvariantCulture, out last))
                        {
                            return;
                        }
                        _numbers.Add((first, last, url));
                    }
                    break;
                default:
                    if (IpNumber.TryParseCidr(entry, out IpNumber start, out IpNumber end) && IpCidrRange.TryParse(entry, out IpCidrRange range))
                    {
                        _prefixes.Add((start, end, range.PrefixLength, url));
                    }
                    break;
            }
        }

        internal string? Find(string key)
        {
            if (string.IsNullOrWhiteSpace(key))
            {
                return null;
            }
            key = key.Trim();
            switch (_registry)
            {
                case RdapBootstrapRegistry.Dns:
                    // Longest matching label suffix: "example.co.uk" tries "example.co.uk", "co.uk", then "uk".
                    string name = key.TrimEnd('.');
                    while (name.Length > 0)
                    {
                        if (_labels.TryGetValue(name, out string? url))
                        {
                            return url;
                        }
                        int dot = name.IndexOf('.');
                        if (dot < 0)
                        {
                            break;
                        }
                        name = name.Substring(dot + 1);
                    }
                    return null;
                case RdapBootstrapRegistry.Asn:
                    string digits = key.StartsWith("AS", StringComparison.OrdinalIgnoreCase) ? key.Substring(2) : key;
                    if (!long.TryParse(digits, NumberStyles.None, CultureInfo.InvariantCulture, out long asn))
                    {
                        return null;
                    }
                    foreach (var (first, last, url) in _numbers)
                    {
                        if (asn >= first && asn <= last)
                        {
                            return url;
                        }
                    }
                    return null;
                default:
                    // Accept an address or a CIDR; the most specific (longest) bootstrap prefix wins.
                    string addressText = key.Split('/')[0];
                    if (!IpNumber.TryParse(addressText, out IpNumber address))
                    {
                        return null;
                    }
                    string? best = null;
                    int bestPrefix = -1;
                    foreach (var (first, last, prefix, url) in _prefixes)
                    {
                        if (prefix > bestPrefix && address.CompareTo(first) >= 0 && address.CompareTo(last) <= 0)
                        {
                            best = url;
                            bestPrefix = prefix;
                        }
                    }
                    return best;
            }
        }
    }
}
