using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Net;
using System.Net.Sockets;

namespace DomainDetective;

public partial class SpfAnalysis {
    private const long HalfOfIpv4 = 1L << 31;
    private const long BroadIpv4 = 1L << 25; // Two /8 blocks. No mail provider lists nearly as many.
    private const int OpenIpv6Prefix = 4; // Public IPv6 addresses are 2000::/3, so this is half of them.
    private const int BroadIpv6Prefix = 16;

    /// <summary>Gets why almost any server may send as this domain, or null when the policy limits who may send.</summary>
    public string? OpenPolicyReason { get; private set; }

    /// <summary>Adds up the senders that pass, in this policy and the ones it includes, from the records already read.</summary>
    /// <returns>A description of ranges that are very large without letting almost everyone send, or null.</returns>
    private string? EvaluateSenderCoverage() {
        OpenPolicyReason = null;
        var ipv4 = new List<(long Start, long End)>();
        string? broadIpv6 = null;
        var budget = new LookupBudget();
        OpenPolicyReason = Inspect(TokenizeSpfRecord(SpfRecord).ToArray(), string.Empty, 0, new HashSet<string>(StringComparer.OrdinalIgnoreCase));
        if (OpenPolicyReason != null) return null;

        long total = 0, covered = -1;
        foreach (var (start, end) in ipv4.OrderBy(static range => range.Start)) {
            long from = Math.Max(start, covered + 1);
            if (end < from) continue;
            total += end - from + 1;
            covered = end;
        }
        string share = (total * 100d / (1L << 32)).ToString("0.#", CultureInfo.InvariantCulture);
        if (total >= HalfOfIpv4) {
            OpenPolicyReason = $"its address ranges cover {share}% of all IPv4 addresses";
            return null;
        }
        return total >= BroadIpv4 ? $"its address ranges cover {share}% of all IPv4 addresses" : broadIpv6;

        // Returns why everyone passes, or null.
        string? Inspect(string[] terms, string source, int depth, HashSet<string> parents) {
            string? redirect = null;
            foreach (string part in ReachableSpfTerms(terms)) {
                string term = part.Trim('"').Trim();
                if (TryGetSpfModifier(term, out string modifier, out string target)) {
                    if (modifier.Equals("redirect", StringComparison.OrdinalIgnoreCase)) redirect = target;
                    continue;
                }
                if (term.Length > 0 && "-~?".IndexOf(term[0]) >= 0) continue;
                term = term.TrimStart('+');
                if (IsAllMechanism(term)) return $"\"+all\"{source} lets every server pass";
                if (term.StartsWith("include:", StringComparison.OrdinalIgnoreCase)) {
                    string? open = InspectTarget(term.Substring(8), depth, parents);
                    if (open != null) return open;
                } else if (term.StartsWith("ip4:", StringComparison.OrdinalIgnoreCase) || term.StartsWith("ip6:", StringComparison.OrdinalIgnoreCase)) {
                    string? open = InspectRange(term, source);
                    if (open != null) return open;
                } else if (IsAddressMechanism(term) && (CoversEveryAddress(term, ipv6: false) || CoversEveryAddress(term, ipv6: true))) {
                    return $"\"{term}\"{source} covers every address";
                }
            }
            return redirect == null ? null : InspectTarget(redirect, depth, parents);
        }

        string? InspectTarget(string name, int depth, HashSet<string> parents) {
            if (!budget.TryTake(depth) || !_policyRecords.TryGetValue(name, out var policy) || string.IsNullOrWhiteSpace(policy.Record) || !parents.Add(name)) {
                return null;
            }
            string? open = Inspect(TokenizeSpfRecord(policy.Record!).ToArray(), " in " + name, depth + 1, parents);
            parents.Remove(name);
            return open;
        }

        string? InspectRange(string term, string source) {
            string[] range = term.Substring(4).Split('/');
            if (!IPAddress.TryParse(range[0], out IPAddress? address)) return null;
            byte[] bytes = address.GetAddressBytes();
            int prefix = bytes.Length * 8;
            if (range.Length > 1 && (!int.TryParse(range[1], NumberStyles.None, CultureInfo.InvariantCulture, out prefix) || prefix > bytes.Length * 8)) return null;
            if (address.AddressFamily == AddressFamily.InterNetwork) {
                long size = 1L << (32 - prefix);
                long start = ((long)bytes[0] << 24 | (long)bytes[1] << 16 | (long)bytes[2] << 8 | bytes[3]) / size * size;
                ipv4.Add((start, start + size - 1));
                return null;
            }
            // Ranges outside 2000::/3 hold no public senders.
            bool isPublic = prefix >= 3 ? bytes[0] >> 5 == 1 : bytes[0] >> (8 - prefix) == 0x20 >> (8 - prefix);
            if (!isPublic) return null;
            if (prefix <= OpenIpv6Prefix) return $"\"{term}\"{source} covers at least half of all public IPv6 addresses";
            if (prefix < BroadIpv6Prefix) broadIpv6 ??= $"\"{term}\"{source} covers far more IPv6 addresses than one organization has";
            return null;
        }
    }

    private static bool IsAddressMechanism(string term) => new[] { "a", "mx" }.Any(name =>
        term.StartsWith(name, StringComparison.OrdinalIgnoreCase) && (term.Length == name.Length || term[name.Length] is ':' or '/'));
}
