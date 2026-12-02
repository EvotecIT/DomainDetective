namespace DomainDetective;

using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Net;

/// <summary>Kind of RDAP object held in an <see cref="IRdapCache"/>.</summary>
public enum RdapCacheKind
{
    /// <summary>An IP network (<c>/ip</c> lookup).</summary>
    IpNetwork,
    /// <summary>An autonomous system (<c>/autnum</c> lookup).</summary>
    Autnum
}

/// <summary>
/// One cached RDAP response. The class is plain data so a caller can persist entries (JSON, a database row) and
/// load them again with <see cref="RdapMemoryCache.Import"/>.
/// </summary>
public sealed class RdapCacheEntry
{
    /// <summary>Kind of object.</summary>
    public RdapCacheKind Kind { get; set; }

    /// <summary>The address or AS number that was looked up, as text.</summary>
    public string Key { get; set; } = string.Empty;

    /// <summary>The RDAP response body.</summary>
    public string Json { get; set; } = string.Empty;

    /// <summary>When the response was retrieved.</summary>
    public DateTimeOffset RetrievedUtc { get; set; }
}

/// <summary>
/// Storage for RDAP network and autonomous-system responses, keyed by the address or AS number that was looked up.
/// A response is not reused for other addresses in the same network, because a registry answers each address with
/// its most specific registration. <see cref="RdapClient"/> decides freshness from
/// <see cref="RdapCacheEntry.RetrievedUtc"/>.
/// </summary>
public interface IRdapCache
{
    /// <summary>Returns the cached response for <paramref name="address"/>, or null.</summary>
    /// <param name="address">Address that was looked up.</param>
    RdapCacheEntry? FindNetwork(IPAddress address);

    /// <summary>Returns the cached response for <paramref name="asn"/>, or null.</summary>
    /// <param name="asn">AS number that was looked up.</param>
    RdapCacheEntry? FindAutnum(long asn);

    /// <summary>Adds an entry, replacing one with the same kind and key.</summary>
    /// <param name="entry">Entry to store.</param>
    void Store(RdapCacheEntry entry);
}

/// <summary>
/// Bounded in-memory <see cref="IRdapCache"/>. When full, the oldest retrieved entries are dropped.
/// <see cref="Export"/> and <see cref="Import"/> let a caller keep entries across restarts.
/// </summary>
public sealed class RdapMemoryCache : IRdapCache
{
    private readonly object _sync = new();
    private readonly Dictionary<string, RdapCacheEntry> _items = new(StringComparer.OrdinalIgnoreCase);

    /// <summary>Creates a cache.</summary>
    /// <param name="capacity">Maximum number of entries kept.</param>
    public RdapMemoryCache(int capacity = 20000)
    {
        if (capacity < 1)
        {
            throw new ArgumentOutOfRangeException(nameof(capacity));
        }
        Capacity = capacity;
    }

    /// <summary>Maximum number of entries kept.</summary>
    public int Capacity { get; }

    /// <summary>Number of entries held.</summary>
    public int Count
    {
        get { lock (_sync) { return _items.Count; } }
    }

    // Canonical text of the address, with IPv4-mapped IPv6 as IPv4.
    internal static string KeyOf(IPAddress address)
    {
        if (address == null)
        {
            throw new ArgumentNullException(nameof(address));
        }
        return (address.IsIPv4MappedToIPv6 ? address.MapToIPv4() : address).ToString();
    }

    /// <inheritdoc />
    public RdapCacheEntry? FindNetwork(IPAddress address) => Find(RdapCacheKind.IpNetwork, KeyOf(address));

    /// <inheritdoc />
    public RdapCacheEntry? FindAutnum(long asn) => Find(RdapCacheKind.Autnum, asn.ToString(CultureInfo.InvariantCulture));

    /// <inheritdoc />
    public void Store(RdapCacheEntry entry)
    {
        if (entry == null)
        {
            throw new ArgumentNullException(nameof(entry));
        }
        string? key = Normalize(entry);
        if (key == null)
        {
            return;
        }
        lock (_sync)
        {
            _items[key] = Copy(entry);
            if (_items.Count > Capacity)
            {
                // Trim a tenth at a time so a full cache does not sort on every store.
                int target = Capacity - Capacity / 10;
                foreach (KeyValuePair<string, RdapCacheEntry> old in _items.OrderBy(static i => i.Value.RetrievedUtc).Take(_items.Count - target).ToList())
                {
                    _items.Remove(old.Key);
                }
            }
        }
    }

    /// <summary>Returns a copy of every entry, for persisting.</summary>
    public IReadOnlyList<RdapCacheEntry> Export()
    {
        lock (_sync)
        {
            return _items.Values.Select(Copy).ToList();
        }
    }

    /// <summary>Adds previously exported entries. Entries that cannot be read are skipped.</summary>
    /// <param name="entries">Entries to add.</param>
    public void Import(IEnumerable<RdapCacheEntry> entries)
    {
        if (entries == null)
        {
            throw new ArgumentNullException(nameof(entries));
        }
        foreach (RdapCacheEntry entry in entries)
        {
            if (entry != null)
            {
                Store(entry);
            }
        }
    }

    /// <summary>Removes every entry.</summary>
    public void Clear()
    {
        lock (_sync) { _items.Clear(); }
    }

    private RdapCacheEntry? Find(RdapCacheKind kind, string key)
    {
        lock (_sync)
        {
            return _items.TryGetValue(kind + "|" + key, out RdapCacheEntry? entry) ? Copy(entry) : null;
        }
    }

    // Entries are copied in and out so a caller changing an entry it holds cannot change the cache.
    private static RdapCacheEntry Copy(RdapCacheEntry entry) =>
        new() { Kind = entry.Kind, Key = entry.Key, Json = entry.Json, RetrievedUtc = entry.RetrievedUtc };

    private static string? Normalize(RdapCacheEntry entry)
    {
        string text = (entry.Key ?? string.Empty).Trim();
        if (entry.Kind == RdapCacheKind.Autnum)
        {
            return long.TryParse(text, NumberStyles.None, CultureInfo.InvariantCulture, out long asn)
                ? entry.Kind + "|" + asn.ToString(CultureInfo.InvariantCulture)
                : null;
        }
        return IPAddress.TryParse(text, out IPAddress? address) ? entry.Kind + "|" + KeyOf(address) : null;
    }
}
