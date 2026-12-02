namespace DomainDetective;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using DomainDetective.IpIntelligence;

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

    /// <summary>First address of the network, or the first AS number as text.</summary>
    public string First { get; set; } = string.Empty;

    /// <summary>Last address of the network, or the last AS number as text.</summary>
    public string Last { get; set; } = string.Empty;

    /// <summary>The RDAP response body.</summary>
    public string Json { get; set; } = string.Empty;

    /// <summary>When the response was retrieved.</summary>
    public DateTimeOffset RetrievedUtc { get; set; }
}

/// <summary>
/// Storage for RDAP network and autonomous-system responses. A network entry answers every address inside it, so one
/// lookup covers a whole block. <see cref="RdapClient"/> decides freshness from <see cref="RdapCacheEntry.RetrievedUtc"/>.
/// </summary>
public interface IRdapCache
{
    /// <summary>Returns the most specific cached network containing <paramref name="address"/>, or null.</summary>
    /// <param name="address">Address to look up.</param>
    RdapCacheEntry? FindNetwork(IPAddress address);

    /// <summary>Returns the cached autonomous system covering <paramref name="asn"/>, or null.</summary>
    /// <param name="asn">AS number.</param>
    RdapCacheEntry? FindAutnum(long asn);

    /// <summary>Adds an entry, replacing one with the same kind and range.</summary>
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
    private readonly Dictionary<string, Item> _items = new(StringComparer.OrdinalIgnoreCase);

    /// <summary>Creates a cache.</summary>
    /// <param name="capacity">Maximum number of entries kept.</param>
    public RdapMemoryCache(int capacity = 20000)
    {
        if (capacity < 1) throw new ArgumentOutOfRangeException(nameof(capacity));
        Capacity = capacity;
    }

    /// <summary>Maximum number of entries kept.</summary>
    public int Capacity { get; }

    /// <summary>Number of entries held.</summary>
    public int Count
    {
        get { lock (_sync) { return _items.Count; } }
    }

    /// <inheritdoc />
    public RdapCacheEntry? FindNetwork(IPAddress address)
    {
        if (address == null) throw new ArgumentNullException(nameof(address));
        IpNumber value = IpNumber.From(address);
        Item? best = null;
        lock (_sync)
        {
            foreach (Item item in _items.Values)
            {
                if (item.Entry.Kind != RdapCacheKind.IpNetwork || item.First.IsIPv6 != value.IsIPv6) continue;
                if (value.CompareTo(item.First) < 0 || value.CompareTo(item.Last) > 0) continue;
                if (best == null || IsNarrower(item, best)) best = item;
            }
        }
        return best?.Entry;
    }

    /// <inheritdoc />
    public RdapCacheEntry? FindAutnum(long asn)
    {
        lock (_sync)
        {
            foreach (Item item in _items.Values)
            {
                if (item.Entry.Kind == RdapCacheKind.Autnum && asn >= item.FirstNumber && asn <= item.LastNumber) return item.Entry;
            }
        }
        return null;
    }

    /// <inheritdoc />
    public void Store(RdapCacheEntry entry)
    {
        if (entry == null) throw new ArgumentNullException(nameof(entry));
        Item? item = Item.Create(entry);
        if (item == null) return;
        lock (_sync)
        {
            _items[item.Key] = item;
            if (_items.Count > Capacity)
            {
                // Trim a tenth at a time so a full cache does not sort on every store.
                int target = Capacity - Capacity / 10;
                foreach (Item old in _items.Values.OrderBy(static i => i.Entry.RetrievedUtc).Take(_items.Count - target).ToList())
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
            return _items.Values.Select(static i => i.Entry).ToList();
        }
    }

    /// <summary>Adds previously exported entries. Entries that cannot be read are skipped.</summary>
    /// <param name="entries">Entries to add.</param>
    public void Import(IEnumerable<RdapCacheEntry> entries)
    {
        if (entries == null) throw new ArgumentNullException(nameof(entries));
        foreach (RdapCacheEntry entry in entries)
        {
            if (entry != null) Store(entry);
        }
    }

    /// <summary>Removes every entry.</summary>
    public void Clear()
    {
        lock (_sync) { _items.Clear(); }
    }

    private static bool IsNarrower(Item candidate, Item current)
    {
        // Narrower when it starts later or ends earlier inside the current best range.
        return candidate.First.CompareTo(current.First) >= 0 && candidate.Last.CompareTo(current.Last) <= 0;
    }

    private sealed class Item
    {
        internal RdapCacheEntry Entry = null!;
        internal string Key = string.Empty;
        internal IpNumber First;
        internal IpNumber Last;
        internal long FirstNumber;
        internal long LastNumber;

        internal static Item? Create(RdapCacheEntry entry)
        {
            var item = new Item { Entry = entry, Key = entry.Kind + "|" + entry.First + "|" + entry.Last };
            if (entry.Kind == RdapCacheKind.Autnum)
            {
                if (!long.TryParse(entry.First, out item.FirstNumber) || !long.TryParse(entry.Last, out item.LastNumber)) return null;
                return item;
            }
            if (!IpNumber.TryParse(entry.First, out item.First) || !IpNumber.TryParse(entry.Last, out item.Last)) return null;
            return item.First.IsIPv6 == item.Last.IsIPv6 ? item : null;
        }
    }
}
