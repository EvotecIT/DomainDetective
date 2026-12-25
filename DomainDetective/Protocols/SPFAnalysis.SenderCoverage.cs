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

    /// <summary>
    /// Works out which addresses pass, in the order receivers evaluate the policy and the ones it includes, and records
    /// whether that is almost everyone or an unusually large part of the internet.
    /// </summary>
    private async Task EvaluateSenderCoverageAsync(CancellationToken cancellationToken) {
        string? openTerm = null;
        var budget = new LookupBudget();
        var everyone = new SenderBlocks();
        everyone.Include(SenderBlocks.Everyone);
        SenderBlocks passing = await Follow(SpfRecord, Subject, string.Empty, everyone, 0, new HashSet<string>(StringComparer.OrdinalIgnoreCase)).ConfigureAwait(false);

        double ipv4 = passing.Share(SenderBlocks.Ipv4), ipv6 = passing.Share(SenderBlocks.PublicIpv6);
        string ranges = ipv4 >= ipv6 ? $"its address ranges cover {Percent(ipv4)}% of all IPv4 addresses" : $"its address ranges cover {Percent(ipv6)}% of all public IPv6 addresses";
        if (ipv4 >= 0.5 || ipv6 >= 0.5) {
            OpenPolicyReason = openTerm ?? ranges;
        } else if (ipv4 >= 1 / 128d || ipv6 >= 1 / 512d) {
            _broadRanges = ranges; // Two IPv4 /8 blocks or an IPv6 /12. No mail provider lists nearly as many.
        }

        // Returns the senders that pass and takes every sender that a term decides about out of the remaining ones.
        async Task<SenderBlocks> Follow(string? record, string? domain, string source, SenderBlocks remaining, int depth, HashSet<string> parents) {
            var passed = new SenderBlocks();
            string? redirect = null;
            foreach (string part in ReachableSpfTerms(TokenizeSpfRecord(record ?? string.Empty))) {
                string term = part.Trim('"').Trim();
                if (TryGetSpfModifier(term, out string modifier, out string target)) {
                    if (modifier.Equals("redirect", StringComparison.OrdinalIgnoreCase)) redirect = target;
                    continue;
                }
                bool passes = term.Length > 0 && "-~?".IndexOf(term[0]) < 0;
                term = term.TrimStart('+', '-', '~', '?');
                SenderBlocks? matched = null;
                if (term.Equals("all", StringComparison.OrdinalIgnoreCase)) {
                    matched = remaining.Take(SenderBlocks.Everyone);
                    if (passes) openTerm ??= $"\"+all\"{source} lets any server pass";
                } else if (term.StartsWith("include:", StringComparison.OrdinalIgnoreCase)) {
                    // Only senders that pass the included policy match.
                    matched = await FollowTarget(term.Substring(8), remaining.Copy(), depth, parents).ConfigureAwait(false);
                    remaining.Remove(matched);
                } else if (term.StartsWith("ip4:", StringComparison.OrdinalIgnoreCase) || term.StartsWith("ip6:", StringComparison.OrdinalIgnoreCase)) {
                    if (SenderBlocks.TryParseRange(term.Substring(4), out var range)) matched = remaining.Take(range);
                } else if (IsAddressMechanism(term)) {
                    var (anyIpv4, anyIpv6) = await MatchesEveryAddressAsync(term, domain, cancellationToken).ConfigureAwait(false);
                    matched = new SenderBlocks();
                    if (anyIpv4) matched.Add(remaining.Take(SenderBlocks.Ipv4));
                    if (anyIpv6) matched.Add(remaining.Take(SenderBlocks.Ipv6));
                    if (passes && (anyIpv4 || anyIpv6)) openTerm ??= $"\"{term}\"{source} covers every address";
                }
                if (passes && matched != null) passed.Add(matched);
            }
            if (redirect != null) passed.Add(await FollowTarget(redirect, remaining, depth, parents).ConfigureAwait(false));
            return passed;
        }

        async Task<SenderBlocks> FollowTarget(string name, SenderBlocks remaining, int depth, HashSet<string> parents) {
            if (!budget.TryTake(depth) || !_policyRecords.TryGetValue(name, out var policy) || string.IsNullOrWhiteSpace(policy.Record) || !parents.Add(name)) {
                return new SenderBlocks();
            }
            SenderBlocks passed = await Follow(policy.Record, name, " in " + name, remaining, depth + 1, parents).ConfigureAwait(false);
            parents.Remove(name);
            return passed;
        }
    }

    private static string Percent(double share) => (share * 100).ToString("0.#", CultureInfo.InvariantCulture);

    private static bool IsAddressMechanism(string term) => new[] { "a", "mx" }.Any(name =>
        term.StartsWith(name, StringComparison.OrdinalIgnoreCase) && (term.Length == name.Length || term[name.Length] is ':' or '/'));

    /// <summary>Whether <c>a</c> or <c>mx</c> has prefix length zero for a kind of address that its name really has.</summary>
    private async Task<(bool Ipv4, bool Ipv6)> MatchesEveryAddressAsync(string term, string? defaultDomain, CancellationToken cancellationToken) {
        string mechanism = term[0] is 'm' or 'M' ? "mx" : "a";
        if (!TryParseDualCidrMechanism(term, mechanism, defaultDomain ?? string.Empty, out string domain, out int ipv4Prefix, out int ipv6Prefix)
            || ipv4Prefix != 0 && ipv6Prefix != 0 || domain.Length == 0 || domain.IndexOf('%') >= 0) {
            return (false, false);
        }
        IEnumerable<string> hosts = new[] { domain };
        if (mechanism == "mx") {
            var mx = await QuerySpfAddressDns(domain, DnsRecordType.MX, cancellationToken).ConfigureAwait(false);
            hosts = CertificateAnalysis.ExtractMxHosts(mx.Answers ?? Array.Empty<DnsAnswer>()).Take(10);
        }
        bool ipv4 = false, ipv6 = false;
        foreach (string host in hosts) {
            ipv4 = ipv4 || ipv4Prefix == 0 && await HasAddress(host, DnsRecordType.A).ConfigureAwait(false);
            ipv6 = ipv6 || ipv6Prefix == 0 && await HasAddress(host, DnsRecordType.AAAA).ConfigureAwait(false);
        }
        return (ipv4, ipv6);

        async Task<bool> HasAddress(string host, DnsRecordType type) =>
            (await QuerySpfAddressDns(host, type, cancellationToken).ConfigureAwait(false)).Answers?.Any(answer => answer.Type == type) == true;
    }

    /// <summary>
    /// A set of senders in blocks of /16, for IPv4 and IPv6. That is exact enough to tell a large part of the internet from
    /// normal ranges, and keeps the work small however many ranges a policy lists. Smaller ranges are left out.
    /// </summary>
    private sealed class SenderBlocks {
        private const int BlocksPerFamily = 1 << 16;
        internal static readonly (int Start, int Count) Ipv4 = (0, BlocksPerFamily);
        internal static readonly (int Start, int Count) Ipv6 = (BlocksPerFamily, BlocksPerFamily);
        internal static readonly (int Start, int Count) PublicIpv6 = (BlocksPerFamily + 0x2000, 0x2000); // 2000::/3
        internal static readonly (int Start, int Count) Everyone = (0, 2 * BlocksPerFamily);

        private readonly ulong[] _blocks;

        internal SenderBlocks() : this(new ulong[2 * BlocksPerFamily / 64]) { }

        private SenderBlocks(ulong[] blocks) => _blocks = blocks;

        internal SenderBlocks Copy() => new((ulong[])_blocks.Clone());

        internal void Add(SenderBlocks other) {
            for (int i = 0; i < _blocks.Length; i++) _blocks[i] |= other._blocks[i];
        }

        internal void Remove(SenderBlocks other) {
            for (int i = 0; i < _blocks.Length; i++) _blocks[i] &= ~other._blocks[i];
        }

        internal void Include((int Start, int Count) range) => Visit(range, (word, mask) => _blocks[word] |= mask);

        /// <summary>Takes the blocks of a range out of this set and returns the ones that were in it.</summary>
        internal SenderBlocks Take((int Start, int Count) range) {
            var taken = new SenderBlocks();
            Visit(range, (word, mask) => {
                taken._blocks[word] = _blocks[word] & mask;
                _blocks[word] &= ~mask;
            });
            return taken;
        }

        internal double Share((int Start, int Count) range) {
            int count = 0;
            Visit(range, (word, mask) => {
                for (ulong bits = _blocks[word] & mask; bits != 0; bits &= bits - 1) count++;
            });
            return (double)count / range.Count;
        }

        internal static bool TryParseRange(string text, out (int Start, int Count) range) {
            range = default;
            string[] parts = text.Split('/');
            if (parts.Length != 2 || !IPAddress.TryParse(parts[0], out IPAddress? address)
                || !int.TryParse(parts[1], NumberStyles.None, CultureInfo.InvariantCulture, out int prefix) || prefix > 16) {
                return false;
            }
            byte[] bytes = address.GetAddressBytes();
            int count = 1 << (16 - prefix);
            int start = (bytes[0] << 8 | bytes[1]) / count * count;
            range = (start + (address.AddressFamily == AddressFamily.InterNetwork ? Ipv4.Start : Ipv6.Start), count);
            return true;
        }

        private static void Visit((int Start, int Count) range, Action<int, ulong> visit) {
            int end = range.Start + range.Count;
            for (int position = range.Start; position < end;) {
                int bits = Math.Min(64 - position % 64, end - position);
                visit(position / 64, (bits == 64 ? ulong.MaxValue : (1UL << bits) - 1) << (position % 64));
                position += bits;
            }
        }
    }
}
