using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Threading;
using System.Threading.Tasks;
using DnsClientX;

namespace DomainDetective;

public partial class SpfAnalysis {
    /// <summary>Gets why almost any server may send as this domain, or null when the policy limits who may send.</summary>
    public string? OpenPolicyReason { get; private set; }
    private string? _broadRanges;
    // A lookup failed or broke a rule. Receivers stop there with an error, so the terms behind it decide nothing. IPv4 and
    // IPv6 senders ask for different records, so one kind can go on without the other.
    private bool _ipv4Stopped, _ipv6Stopped;

    /// <summary>
    /// Works out which addresses pass, in the order receivers evaluate the policy and the ones it includes, and records
    /// whether that is almost everyone or an unusually large part of the internet.
    /// </summary>
    private async Task EvaluateSenderCoverageAsync(CancellationToken cancellationToken) {
        string? openTerm = null;
        var budget = new LookupBudget();
        SenderRanges passing = await Follow(SpfRecord, Subject, string.Empty, SenderRanges.Everyone(), 0, new HashSet<string>(StringComparer.OrdinalIgnoreCase)).ConfigureAwait(false);

        double ipv4 = passing.Ipv4Share, ipv6 = passing.PublicIpv6Share;
        string ranges = ipv4 >= ipv6 ? $"its address ranges cover {Percent(ipv4)}% of all IPv4 addresses" : $"its address ranges cover {Percent(ipv6)}% of all public IPv6 addresses";
        if (ipv4 >= 0.5 || ipv6 >= 0.5) {
            OpenPolicyReason = openTerm ?? ranges;
        } else if (ipv4 >= 1 / 128d || ipv6 >= 1 / 512d) {
            _broadRanges = ranges; // Two IPv4 /8 blocks or an IPv6 /12. No mail provider lists nearly as many.
        }

        // Returns the senders that pass and takes every sender that a term decides about out of the remaining ones.
        async Task<SenderRanges> Follow(string? record, string? domain, string source, SenderRanges remaining, int depth, HashSet<string> parents) {
            var passed = new SenderRanges();
            string? redirect = null;
            foreach (string part in ReachableSpfTerms(TokenizeSpfRecord(record ?? string.Empty))) {
                string term = part.Trim('"').Trim();
                if (TryGetSpfModifier(term, out string modifier, out string target)) {
                    if (modifier.Equals("redirect", StringComparison.OrdinalIgnoreCase)) redirect = target;
                    continue;
                }
                bool passes = term.Length > 0 && "-~?".IndexOf(term[0]) < 0;
                term = term.TrimStart('+', '-', '~', '?');
                if (AddressTerm(term, domain) is { } lookup && _failedAddressTerms.TryGetValue(lookup, out var failed)) StopCoverage(failed.Ipv4, failed.Ipv6);
                remaining.Drop(_ipv4Stopped, _ipv6Stopped);
                SenderRanges? matched = null;
                if (term.Equals("all", StringComparison.OrdinalIgnoreCase)) {
                    matched = remaining.TakeAll();
                    if (passes) openTerm ??= $"\"+all\"{source} lets any server pass";
                } else if (term.StartsWith("include:", StringComparison.OrdinalIgnoreCase)) {
                    // Only senders that pass the included policy match.
                    matched = await FollowTarget(term.Substring(8), remaining.Copy(), depth, parents).ConfigureAwait(false);
                    remaining.Remove(matched);
                } else if (term.StartsWith("ip4:", StringComparison.OrdinalIgnoreCase) || term.StartsWith("ip6:", StringComparison.OrdinalIgnoreCase)) {
                    string[] range = term.Substring(4).Split('/');
                    if (IPAddress.TryParse(range[0], out IPAddress? address)) {
                        matched = new SenderRanges();
                        int prefix = address.AddressFamily == AddressFamily.InterNetwork ? 32 : 128;
                        if (range.Length == 1 || int.TryParse(range[1], NumberStyles.None, CultureInfo.InvariantCulture, out prefix)) remaining.Take(address, prefix, matched);
                    }
                } else if (term.StartsWith("exists:", StringComparison.OrdinalIgnoreCase)) {
                    // The answer is the same for every sender unless a macro depends on the sender. Such a term matches few of them.
                    string name = ExpandDomainMacro(term.Substring(7), domain);
                    var found = name.IndexOf('%') < 0 ? await AddressesAsync(name, DnsRecordType.A, cancellationToken).ConfigureAwait(false) : new List<IPAddress>();
                    if (found == null) {
                        StopCoverage(ipv4: true, ipv6: true);
                    } else if (found.Count > 0) {
                        matched = remaining.TakeAll();
                        if (passes) openTerm ??= $"\"{term}\"{source} matches every server";
                    }
                } else if (IsAddressMechanism(term)) {
                    matched = new SenderRanges();
                    var addressRanges = await AddressRangesAsync(term, domain, cancellationToken).ConfigureAwait(false);
                    remaining.Drop(_ipv4Stopped, _ipv6Stopped); // Addresses found before a failure do not count.
                    foreach (var (address, prefix) in addressRanges) {
                        remaining.Take(address, prefix, matched);
                        if (passes && prefix == 0) openTerm ??= $"\"{term}\"{source} covers every address";
                    }
                }
                if (passes && matched != null) passed.Add(matched);
            }
            remaining.Drop(_ipv4Stopped, _ipv6Stopped);
            if (redirect != null) passed.Add(await FollowTarget(redirect, remaining, depth, parents).ConfigureAwait(false));
            return passed;
        }

        async Task<SenderRanges> FollowTarget(string name, SenderRanges remaining, int depth, HashSet<string> parents) {
            if (!budget.TryTake(depth) || !_policyRecords.TryGetValue(name, out var policy)) return new SenderRanges();
            if (string.IsNullOrWhiteSpace(policy.Record) || !TryValidateSpfSyntax(policy.Record!, out _, out _, out _) || !parents.Add(name)) {
                StopCoverage(ipv4: true, ipv6: true);
                return new SenderRanges();
            }
            SenderRanges passed = await Follow(policy.Record, name, " in " + name, remaining, depth + 1, parents).ConfigureAwait(false);
            parents.Remove(name);
            return passed;
        }
    }

    private void StopCoverage(bool ipv4, bool ipv6) {
        _ipv4Stopped |= ipv4;
        _ipv6Stopped |= ipv6;
    }

    private static string Percent(double share) => (share * 100).ToString("0.#", CultureInfo.InvariantCulture);

    /// <summary>Replaces <c>%{d}</c>, the domain of the policy, which is the only macro that is known without a sender.</summary>
    private static string ExpandDomainMacro(string name, string? domain) =>
        string.IsNullOrEmpty(domain) ? name : name.Replace("%{d}", domain).Replace("%{D}", domain);

    private static bool IsAddressMechanism(string term) => new[] { "a", "mx" }.Any(name =>
        term.StartsWith(name, StringComparison.OrdinalIgnoreCase) && (term.Length == name.Length || term[name.Length] is ':' or '/'));

    /// <summary>The ranges that <c>a</c> or <c>mx</c> with a prefix length matches, for the addresses its name really has.</summary>
    private async Task<List<(IPAddress Address, int Prefix)>> AddressRangesAsync(string term, string? defaultDomain, CancellationToken cancellationToken) {
        var ranges = new List<(IPAddress Address, int Prefix)>();
        string mechanism = term[0] is 'm' or 'M' ? "mx" : "a";
        // Single addresses never add up to a large part of the internet, so they need no lookup.
        if (!TryParseDualCidrMechanism(term, mechanism, defaultDomain ?? string.Empty, out string domain, out int ipv4Prefix, out int ipv6Prefix)
            || ipv4Prefix == 32 && ipv6Prefix > 64) {
            return ranges;
        }
        domain = ExpandDomainMacro(domain, defaultDomain);
        if (domain.Length == 0 || domain.IndexOf('%') >= 0) return ranges;
        IEnumerable<string> hosts = new[] { domain };
        if (mechanism == "mx") {
            var mx = await QuerySpfAddressDns(domain, DnsRecordType.MX, cancellationToken).ConfigureAwait(false);
            if (mx.Error != null || mx.Answers?.Count(answer => answer.Type == DnsRecordType.MX) > 10) {
                StopCoverage(ipv4: true, ipv6: true);
                return ranges;
            }
            hosts = CertificateAnalysis.ExtractMxHosts(mx.Answers ?? Array.Empty<DnsAnswer>());
        }
        foreach (string host in hosts) {
            if (ipv4Prefix < 32 && !_ipv4Stopped) {
                var addresses = await AddressesAsync(host, DnsRecordType.A, cancellationToken).ConfigureAwait(false);
                if (addresses == null) StopCoverage(ipv4: true, ipv6: false);
                else ranges.AddRange(addresses.Select(address => (address, ipv4Prefix)));
            }
            if (ipv6Prefix <= 64 && !_ipv6Stopped) {
                var addresses = await AddressesAsync(host, DnsRecordType.AAAA, cancellationToken).ConfigureAwait(false);
                if (addresses == null) StopCoverage(ipv4: false, ipv6: true);
                else ranges.AddRange(addresses.Select(address => (address, ipv6Prefix)));
            }
        }
        return ranges;
    }

    /// <summary>The addresses of a name, or null when the lookup failed.</summary>
    private async Task<List<IPAddress>?> AddressesAsync(string host, DnsRecordType type, CancellationToken cancellationToken) {
        var result = await QuerySpfAddressDns(host, type, cancellationToken).ConfigureAwait(false);
        if (result.Error != null) return null;
        var addresses = new List<IPAddress>();
        foreach (DnsAnswer answer in result.Answers ?? Array.Empty<DnsAnswer>()) {
            if (answer.Type == type && IPAddress.TryParse(answer.Data, out IPAddress? address)) addresses.Add(address);
        }
        return addresses;
    }

    /// <summary>
    /// A set of senders: IPv4 addresses, and IPv6 networks of /64. Smaller IPv6 ranges are left out, because even millions
    /// of them are a tiny part of the internet.
    /// </summary>
    private sealed class SenderRanges {
        // A policy with more separate ranges than this is hostile. Ranges beyond it still count from /16 up.
        private const int MaxSmallRanges = 20_000;
        private const ulong PublicIpv6Start = 0x2000_0000_0000_0000, PublicIpv6End = 0x3FFF_FFFF_FFFF_FFFF; // 2000::/3

        // Sorted and separate in the set of remaining senders. A set of matched senders only has separate ranges.
        private readonly List<(ulong First, ulong Last)> _ipv4 = new(), _ipv6 = new();

        internal static SenderRanges Everyone() {
            var everyone = new SenderRanges();
            everyone._ipv4.Add((0, uint.MaxValue));
            everyone._ipv6.Add((0, ulong.MaxValue));
            return everyone;
        }

        internal double Ipv4Share => Size(_ipv4, 0, uint.MaxValue) / 4294967296d;

        internal double PublicIpv6Share => Size(_ipv6, PublicIpv6Start, PublicIpv6End) / 2305843009213693952d;

        internal SenderRanges Copy() {
            var copy = new SenderRanges();
            copy.Add(this);
            return copy;
        }

        internal void Add(SenderRanges other) {
            _ipv4.AddRange(other._ipv4);
            _ipv6.AddRange(other._ipv6);
        }

        internal void Drop(bool ipv4, bool ipv6) {
            if (ipv4) _ipv4.Clear();
            if (ipv6) _ipv6.Clear();
        }

        internal SenderRanges TakeAll() {
            SenderRanges all = Copy();
            _ipv4.Clear();
            _ipv6.Clear();
            return all;
        }

        internal void Remove(SenderRanges other) {
            foreach (var (first, last) in other._ipv4) Take(_ipv4, first, last, null);
            foreach (var (first, last) in other._ipv6) Take(_ipv6, first, last, null);
        }

        /// <summary>Moves the part of a range that is still in this set to the matched senders.</summary>
        internal void Take(IPAddress address, int prefix, SenderRanges matched) {
            byte[] bytes = address.GetAddressBytes();
            bool ipv4 = bytes.Length == 4;
            int width = ipv4 ? 32 : 64;
            List<(ulong First, ulong Last)> ranges = ipv4 ? _ipv4 : _ipv6;
            if (prefix < 0 || prefix > width || prefix > 16 && ranges.Count >= MaxSmallRanges) return;
            ulong value = 0;
            for (int i = 0; i < width / 8; i++) value = value << 8 | bytes[i];
            ulong hosts = prefix == 0 ? ulong.MaxValue >> (64 - width) : (1UL << (width - prefix)) - 1;
            Take(ranges, value & ~hosts, value | hosts, ipv4 ? matched._ipv4 : matched._ipv6);
        }

        private static void Take(List<(ulong First, ulong Last)> ranges, ulong first, ulong last, List<(ulong First, ulong Last)>? taken) {
            int low = 0, high = ranges.Count;
            while (low < high) {
                int middle = (low + high) / 2;
                if (ranges[middle].Last < first) low = middle + 1; else high = middle;
            }
            int end = low;
            var kept = new List<(ulong First, ulong Last)>(2);
            for (; end < ranges.Count && ranges[end].First <= last; end++) {
                var (start, stop) = ranges[end];
                taken?.Add((Math.Max(start, first), Math.Min(stop, last)));
                if (start < first) kept.Add((start, first - 1));
                if (stop > last) kept.Add((last + 1, stop));
            }
            if (end == low) return;
            ranges.RemoveRange(low, end - low);
            ranges.InsertRange(low, kept);
        }

        private static ulong Size(List<(ulong First, ulong Last)> ranges, ulong first, ulong last) {
            ulong size = 0;
            foreach (var (start, stop) in ranges) {
                if (start <= last && stop >= first) size += Math.Min(stop, last) - Math.Max(start, first) + 1;
            }
            return size;
        }
    }
}
