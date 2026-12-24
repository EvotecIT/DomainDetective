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
    private readonly Dictionary<string, (string? Record, bool IsVoid, bool Failed)> _policyRecords = new(StringComparer.OrdinalIgnoreCase);

    /// <summary>
    /// Names that resolve to nothing, one for each lookup, for the senders that need the most of them. Names that contain
    /// macros or depend on the sender, as with <c>ptr</c>, are not looked up.
    /// </summary>
    public List<string> VoidLookups { get; private set; } = new();

    /// <summary>Whether evaluating the policy can take more than the two void lookups that receivers allow.</summary>
    public bool ExceedsVoidLookups => VoidLookups.Count > MaxVoidLookups;

    /// <summary>
    /// Whether the limit may still be exceeded, because some names depend on the sender or could not be looked up.
    /// </summary>
    public bool VoidLookupsInconclusive { get; private set; }

    /// <summary>The void lookups on the way through a policy: those found, and how many there can be at most.</summary>
    private sealed class VoidPath {
        internal static readonly VoidPath Empty = new(Array.Empty<string>(), 0);

        private VoidPath(string[] names, int possible) {
            Names = names;
            Possible = possible;
        }

        internal string[] Names { get; }
        internal int Possible { get; }

        internal VoidPath With(string name) => new(Names.Concat(new[] { name }).ToArray(), Possible + 1);
        internal VoidPath WithUnknown(int count) => new(Names, Possible + count);

        internal static VoidPath? Worse(VoidPath? first, VoidPath? second) => first == null ? second
            : second == null ? first
            : new(second.Names.Length > first.Names.Length ? second.Names : first.Names, Math.Max(first.Possible, second.Possible));
    }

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
        var (passing, others) = Follow(policy, Subject, VoidPath.Empty, new HashSet<string>(StringComparer.OrdinalIgnoreCase));
        VoidPath worst = VoidPath.Worse(passing, others) ?? VoidPath.Empty;
        VoidLookups = worst.Names.ToList();
        VoidLookupsInconclusive = !ExceedsVoidLookups && worst.Possible > MaxVoidLookups;
        if (ExceedsVoidLookups) {
            logger?.WriteWarningCode(SpfCodes.VoidLookupsExceeded, "SPF policy needs {0} lookups that find nothing, more than the {1} that receivers allow: {2}",
                VoidLookups.Count, MaxVoidLookups, string.Join(", ", VoidLookups.Distinct(StringComparer.OrdinalIgnoreCase)));
        }

        // Follows a policy in order. A sender takes one path through it, so the lookups of senders that pass are kept apart
        // from those of all others: in an include, only the others go on to the next mechanism. A path nobody takes is null.
        (VoidPath? Passing, VoidPath? Others) Follow(string[] terms, string? domain, VoidPath path, HashSet<string> parents) {
            string? redirect = null;
            VoidPath? passing = null;
            VoidPath? others = null;
            foreach (string part in ReachableSpfTerms(terms)) {
                string token = part.Trim('"').Trim();
                char qualifier = token.Length > 0 && "+-~?".IndexOf(token[0]) >= 0 ? token[0] : '+';
                if (IsAllMechanism(token)) {
                    End(path, qualifier);
                    return (passing, others);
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
                    var included = FollowRecord(token.Substring("include:".Length), path, parents);
                    End(included.Passing, qualifier);
                    if (included.Others == null) {
                        return (passing, others);
                    }
                    path = included.Others;
                    continue;
                }
                if (AddressTerm(token, domain) is { } term && queries.TryGetValue(term, out var query)) {
                    if (query.Result.IsVoid) {
                        path = path.With(term.Name); // Matches nobody.
                        continue;
                    }
                    if (query.Result.Failed) {
                        path = path.WithUnknown(1);
                    } else if (term.Term == "exists") {
                        if (query.Result.Matches) {
                            End(path, qualifier);
                            return (passing, others);
                        }
                        continue;
                    }
                } else if (token.IndexOf('%') >= 0 || token.StartsWith("ptr", StringComparison.OrdinalIgnoreCase)) {
                    path = path.WithUnknown(1);
                }
                End(path, qualifier); // Matches some senders; the rest go on.
            }
            if (redirect != null) {
                var redirected = FollowRecord(redirect, path, parents);
                return (VoidPath.Worse(passing, redirected.Passing), VoidPath.Worse(others, redirected.Others));
            }
            return (passing, VoidPath.Worse(others, path));

            void End(VoidPath? end, char result) {
                if (result == '+') {
                    passing = VoidPath.Worse(passing, end);
                } else {
                    others = VoidPath.Worse(others, end);
                }
            }
        }

        (VoidPath? Passing, VoidPath? Others) FollowRecord(string name, VoidPath path, HashSet<string> parents) {
            _policyRecords.TryGetValue(name, out var found);
            // A macro makes the name depend on the sender, so its literal text says nothing. The policy behind it, like one
            // that could not be read, may need any number of lookups.
            if (name.IndexOf('%') >= 0 || found.Failed) {
                VoidPath unknown = path.WithUnknown(MaxVoidLookups + 1);
                return (unknown, unknown);
            }
            if (found.IsVoid) {
                return (null, path.With(name));
            }
            if (string.IsNullOrWhiteSpace(found.Record) || !parents.Add(name)) {
                return (null, path);
            }
            var result = Follow(TokenizeSpfRecord(found.Record!).ToArray(), name, path, parents);
            parents.Remove(name);
            return result;
        }

        async Task<(bool IsVoid, bool Matches, bool Failed)> QueryAsync((string Term, string Name) term) {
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
                        return (false, answers.Any(answer => answer.Type == type), false);
                    }
                }
                return (true, false, false);
            } catch (Exception ex) when (!cancellationToken.IsCancellationRequested) {
                // A lookup that fails says nothing about the name.
                logger?.WriteVerbose("SPF {0} lookup of {1} failed: {2}", term.Term, term.Name, ex.Message);
                return (false, false, true);
            }
        }
    }

    private async Task<(DnsAnswer[] Answers, bool IsVoid)> QueryTermAsync(string name, DnsRecordType type, CancellationToken cancellationToken) {
        if (QueryDnsOverride != null) {
            DnsAnswer[] answers = await QueryDnsOverride(name, type).WaitWithCancellation(cancellationToken);
            return (answers, answers.Length == 0);
        }
        return await DnsConfiguration.QueryPolicyTermAsync(name, type, includeAliasesInFilter: true, cancellationToken: cancellationToken);
    }
}
