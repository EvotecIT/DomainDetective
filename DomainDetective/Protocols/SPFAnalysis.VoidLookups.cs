using DnsClientX;
using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;

namespace DomainDetective;

public partial class SpfAnalysis {
    // RFC 7208, section 4.6.4: more lookups without an answer than this end in a permanent error.
    private const int MaxVoidLookups = 2;

    // What the count of DNS lookups met on its way: names to resolve, and the policies behind includes and redirects.
    private readonly HashSet<(string Term, string Name)> _addressTerms = new();
    private readonly Dictionary<string, (string? Record, bool IsVoid)> _policyRecords = new(StringComparer.OrdinalIgnoreCase);

    /// <summary>
    /// Names that resolve to nothing, one for each lookup, for a sender that no address in the policy matches. Names that
    /// contain macros or depend on the sender, as with <c>ptr</c>, are not looked up.
    /// </summary>
    public List<string> VoidLookups { get; private set; } = new();

    /// <summary>Whether evaluating the policy can take more than the two void lookups that receivers allow.</summary>
    public bool ExceedsVoidLookups => VoidLookups.Count > MaxVoidLookups;

    /// <summary>Remembers a mechanism whose name has to resolve.</summary>
    private void AddAddressTerm(string token, string? currentDomain) {
        if (AddressTerm(token, currentDomain) is { } term) {
            _addressTerms.Add(term);
        }
    }

    private static (string Term, string Name)? AddressTerm(string token, string? currentDomain) {
        string term = token.StartsWith("exists:", StringComparison.OrdinalIgnoreCase) ? "exists"
            : !IsDnsLookupMechanism(token) ? string.Empty
            : token.StartsWith("mx", StringComparison.OrdinalIgnoreCase) ? "mx"
            : token.StartsWith("a", StringComparison.OrdinalIgnoreCase) ? "a" : string.Empty;
        string? name = ExtractMechanismDomain(token) is { Length: > 0 } explicitName ? explicitName : currentDomain;
        return term.Length > 0 && !string.IsNullOrWhiteSpace(name) && name!.IndexOf('%') < 0 ? (term, name.TrimEnd('.')) : null;
    }

    private async Task FindVoidLookupsAsync(string[] policy, InternalLogger? logger, CancellationToken cancellationToken) {
        var queries = _addressTerms.ToDictionary(static term => term, QueryAsync);
        await Task.WhenAll(queries.Values);
        Follow(policy, Subject, new HashSet<string>(StringComparer.OrdinalIgnoreCase));
        if (ExceedsVoidLookups) {
            logger?.WriteWarningCode(SpfCodes.VoidLookupsExceeded, "SPF policy needs {0} lookups that find nothing, more than the {1} that receivers allow: {2}",
                VoidLookups.Count, MaxVoidLookups, string.Join(", ", VoidLookups.Distinct(StringComparer.OrdinalIgnoreCase)));
        }

        // Follows a policy in order, until a mechanism that matches every sender. Returns whether every sender passes: an
        // earlier mechanism such as -ip4 can end the policy differently for some of them.
        bool Follow(string[] terms, string? domain, HashSet<string> path) {
            string? redirect = null;
            bool onlyPasses = true;
            foreach (string part in ReachableSpfTerms(terms)) {
                string token = part.Trim('"').Trim();
                char qualifier = token.Length > 0 && "+-~?".IndexOf(token[0]) >= 0 ? token[0] : '+';
                if (IsAllMechanism(token)) {
                    return onlyPasses && qualifier == '+';
                }
                token = token.TrimStart('+', '-', '~', '?');
                if (token.StartsWith("redirect=", StringComparison.OrdinalIgnoreCase)) {
                    redirect = token.Substring("redirect=".Length);
                    continue;
                }
                if (TryGetSpfModifier(token, out _, out _) || token.Equals("v=spf1", StringComparison.OrdinalIgnoreCase)) {
                    continue;
                }
                if (token.StartsWith("include:", StringComparison.OrdinalIgnoreCase)) {
                    // An include matches only when the included policy ends in a pass.
                    if (FollowRecord(token.Substring("include:".Length), path)) {
                        return onlyPasses && qualifier == '+';
                    }
                } else if (AddressTerm(token, domain) is { } term && queries.TryGetValue(term, out var query)) {
                    if (query.Result.IsVoid) {
                        VoidLookups.Add(term.Name);
                        continue; // Matches nobody.
                    }
                    if (term.Term == "exists" && query.Result.Matches) {
                        return onlyPasses && qualifier == '+';
                    }
                }
                onlyPasses &= qualifier == '+';
            }
            return redirect != null && FollowRecord(redirect, path) && onlyPasses;
        }

        bool FollowRecord(string name, HashSet<string> path) {
            // A macro makes the name depend on the sender, so its literal text says nothing.
            if (name.IndexOf('%') >= 0 || !_policyRecords.TryGetValue(name, out var found)) {
                return false;
            }
            if (found.IsVoid) {
                VoidLookups.Add(name);
            }
            if (string.IsNullOrWhiteSpace(found.Record) || !path.Add(name)) {
                return false;
            }
            bool passes = Follow(TokenizeSpfRecord(found.Record!).ToArray(), name, path);
            path.Remove(name);
            return passes;
        }

        async Task<(bool IsVoid, bool Matches)> QueryAsync((string Term, string Name) term) {
            DnsRecordType[] types = term.Term switch {
                "mx" => new[] { DnsRecordType.MX },
                "exists" => new[] { DnsRecordType.A },
                // The sender's address decides which of the two is asked for, so only a name without both is void for everyone.
                _ => new[] { DnsRecordType.A, DnsRecordType.AAAA }
            };
            try {
                foreach (DnsRecordType type in types) {
                    var (answers, isVoid) = await QueryTermAsync(term.Name, type, cancellationToken);
                    if (!isVoid) {
                        return (false, answers.Any(answer => answer.Type == type));
                    }
                }
                return (true, false);
            } catch (Exception ex) when (!cancellationToken.IsCancellationRequested) {
                // A lookup that fails says nothing about the name.
                logger?.WriteVerbose("SPF {0} lookup of {1} failed: {2}", term.Term, term.Name, ex.Message);
                return (false, false);
            }
        }
    }

    private async Task<(DnsAnswer[] Answers, bool IsVoid)> QueryTermAsync(string name, DnsRecordType type, CancellationToken cancellationToken) {
        if (QueryDnsOverride != null) {
            DnsAnswer[] answers = await QueryDnsOverride(name, type);
            return (answers, answers.Length == 0);
        }
        return await DnsConfiguration.QueryPolicyTermAsync(name, type, includeAliasesInFilter: true, cancellationToken: cancellationToken);
    }
}
