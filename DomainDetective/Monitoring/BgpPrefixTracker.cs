using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;

namespace DomainDetective.Monitoring;

/// <summary>Prefixes and every AS number that announces them. <see cref="Failures"/> tells which lookups are missing.</summary>
internal sealed class BgpPrefixLookup {
    internal Dictionary<string, int[]> Prefixes { get; } = new(StringComparer.Ordinal);
    internal List<Exception> Failures { get; } = new();

    internal static BgpPrefixLookup From(Dictionary<string, int> prefixes) {
        var lookup = new BgpPrefixLookup();
        foreach (var prefix in prefixes) {
            lookup.Prefixes[prefix.Key] = new[] { prefix.Value };
        }
        return lookup;
    }
}

/// <summary>Remembers who announces the prefixes of one domain and reports changes.</summary>
internal sealed class BgpPrefixTracker {
    private readonly Dictionary<string, int[]> _known = new(StringComparer.Ordinal);
    private bool _complete;

    /// <summary>
    /// Compares a lookup with what is known. Prefixes are remembered silently until one lookup was complete.
    /// A change is remembered only after its notification was sent, so a failed one is sent again.
    /// </summary>
    internal async Task UpdateAsync(string domain, BgpPrefixLookup lookup, Func<string, CancellationToken, Task> notify, CancellationToken ct) {
        foreach (var prefix in lookup.Prefixes) {
            ct.ThrowIfCancellationRequested();
            int[] origins = prefix.Value.Distinct().OrderBy(asn => asn).ToArray();
            if (_known.TryGetValue(prefix.Key, out int[]? previous)) {
                if (!previous.SequenceEqual(origins)) {
                    await notify($"Prefix {prefix.Key} for {domain} changed from {Describe(previous)} to {Describe(origins)}", ct).ConfigureAwait(false);
                }
            } else if (_complete) {
                await notify($"Prefix {prefix.Key} for {domain} announced by {Describe(origins)}", ct).ConfigureAwait(false);
            }
            _known[prefix.Key] = origins;
        }
        ct.ThrowIfCancellationRequested();
        _complete |= lookup.Failures.Count == 0;
    }

    private static string Describe(int[] origins) => string.Join(", ", origins.Select(asn => $"AS{asn}"));
}
