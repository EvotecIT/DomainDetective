using DnsClientX;
using DomainDetective.Helpers;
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
    private readonly Dictionary<(string Term, string Name), (bool Ipv4, bool Ipv6)> _failedAddressTerms = new();
    private readonly Dictionary<string, (string? Record, bool IsVoid, string? Error)> _policyRecords = new(StringComparer.OrdinalIgnoreCase);

    // The first include or redirect target that has no SPF record.
    private string? _targetWithoutPolicy;

    /// <summary>
    /// Names that resolve to nothing, one for each lookup, on the longest way through the policy. A name with only IPv4 or
    /// only IPv6 addresses is listed when it takes senders that the policy allows past the limit. Names that
    /// depend on the sender, through a macro or <c>ptr</c>, are not looked up.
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
        string? name = ExtractMechanismDomain(token) is { Length: > 0 } explicitName ? ExpandDomainMacro(explicitName, currentDomain) : currentDomain;
        return term.Length > 0 && !string.IsNullOrWhiteSpace(name) && name!.IndexOf('%') < 0 ? (term, name.TrimEnd('.')) : null;
    }

    private async Task FindVoidLookupsAsync(string[] policy, InternalLogger? logger, CancellationToken cancellationToken) {
        var addressTerms = _addressTerms.ToArray();
        var termAnswers = await BoundedAsync.RunAsync(addressTerms, QueryAsync, 16, cancellationToken);
        var queries = addressTerms.Zip(termAnswers, static (term, answer) => (term, answer)).ToDictionary(static item => item.term, static item => item.answer);
        _failedAddressTerms.Clear();
        foreach (var query in queries) {
            _failedAddressTerms[query.Key] = (query.Value.Ipv4 == TermAnswer.Failed, query.Value.Ipv6 == TermAnswer.Failed);
        }
        // An IPv4 sender asks for A records and an IPv6 sender for AAAA records, so the two can meet different void lookups.
        VoidPath? stopped = null;
        var ipv4 = FollowPolicy(ipv6: false);
        var ipv6 = FollowPolicy(ipv6: true);
        VoidPath worst4 = ipv4.Worst;
        VoidPath worst6 = ipv6.Worst;
        var (fewer, more) = worst4.Names.Length <= worst6.Names.Length ? (worst4.Names, worst6.Names) : (worst6.Names, worst4.Names);
        string senders = string.Empty;
        if (fewer.Length > MaxVoidLookups) {
            VoidLookups = fewer.ToList();
        } else if (ipv4.Passing?.Names.Length > MaxVoidLookups) {
            VoidLookups = ipv4.Passing.Names.ToList();
            senders = " for IPv4 senders";
        } else if (ipv6.Passing?.Names.Length > MaxVoidLookups) {
            VoidLookups = ipv6.Passing.Names.ToList();
            senders = " for IPv6 senders";
        } else {
            // A name with only one kind of address is no problem as long as it stops nobody.
            VoidLookups = fewer.Where(name => more.Contains(name, StringComparer.OrdinalIgnoreCase)).ToList();
        }
        VoidLookupsInconclusive = !ExceedsVoidLookups && (Math.Min(worst4.Possible, worst6.Possible) > MaxVoidLookups
            || ipv4.Passing?.Possible > MaxVoidLookups || ipv6.Passing?.Possible > MaxVoidLookups);
        if (ExceedsVoidLookups) {
            logger?.WriteWarningCode(SpfCodes.VoidLookupsExceeded, "SPF policy needs {0} lookups that find nothing{1}, more than the {2} that receivers allow: {3}",
                VoidLookups.Count, senders, MaxVoidLookups, string.Join(", ", VoidLookups.Distinct(StringComparer.OrdinalIgnoreCase)));
        }

        (VoidPath? Passing, VoidPath Worst) FollowPolicy(bool ipv6) {
            stopped = null;
            var (passing, others) = Follow(policy, Subject, VoidPath.Empty, new HashSet<string>(StringComparer.OrdinalIgnoreCase), ipv6);
            return (passing, VoidPath.Worse(VoidPath.Worse(passing, others), stopped) ?? VoidPath.Empty);
        }

        // Follows a policy in order. A sender takes one path through it, so the lookups of senders that pass are kept apart
        // from those of all others: in an include, only the others go on to the next mechanism. A path nobody takes is null.
        (VoidPath? Passing, VoidPath? Others) Follow(string[] terms, string? domain, VoidPath path, HashSet<string> parents, bool ipv6) {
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
                    var included = FollowRecord(token.Substring("include:".Length), path, parents, ipv6);
                    End(included.Passing, qualifier);
                    if (included.Others == null) {
                        return (passing, others);
                    }
                    path = included.Others;
                    continue;
                }
                bool ip4Term = token.StartsWith("ip4:", StringComparison.OrdinalIgnoreCase);
                if (ip4Term || token.StartsWith("ip6:", StringComparison.OrdinalIgnoreCase)) {
                    if (ip4Term == ipv6) {
                        continue; // Matches only the other kind of sender.
                    }
                    End(path, qualifier);
                    if (token.EndsWith("/0", StringComparison.Ordinal)) {
                        return (passing, others);
                    }
                    continue;
                }
                if (AddressTerm(token, domain) is { } term && queries.TryGetValue(term, out var query)) {
                    TermAnswer answer = ipv6 ? query.Ipv6 : query.Ipv4;
                    if (answer == TermAnswer.Void) {
                        path = path.With(term.Name); // Matches nobody.
                        continue;
                    }
                    if (answer == TermAnswer.Failed) {
                        path = path.WithUnknown(1);
                    } else if (term.Term == "exists") {
                        if (answer == TermAnswer.Address) {
                            End(path, qualifier);
                            return (passing, others);
                        }
                        continue;
                    } else if (answer == TermAnswer.Address && term.Term == "a" && CoversEveryAddress(token, ipv6)) {
                        End(path, qualifier);
                        return (passing, others);
                    }
                } else if (token.IndexOf('%') >= 0 || token.StartsWith("ptr", StringComparison.OrdinalIgnoreCase)) {
                    path = path.WithUnknown(1);
                }
                End(path, qualifier); // Matches some senders; the rest go on.
            }
            if (redirect != null) {
                var redirected = FollowRecord(redirect, path, parents, ipv6);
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

        (VoidPath? Passing, VoidPath? Others) FollowRecord(string name, VoidPath path, HashSet<string> parents, bool ipv6) {
            bool known = _policyRecords.TryGetValue(name, out var found);
            // A macro makes the name depend on the sender, so its literal text says nothing. The policy behind it, like one
            // that could not be read, may need any number of lookups.
            if (name.IndexOf('%') >= 0 || found.Error != null) {
                VoidPath unknown = path.WithUnknown(MaxVoidLookups + 1);
                return (unknown, unknown);
            }
            if (!known) {
                return (null, path);
            }
            if (string.IsNullOrWhiteSpace(found.Record) || !parents.Add(name)) {
                // A target without a policy, or a loop, ends the whole evaluation with a permanent error.
                if (string.IsNullOrWhiteSpace(found.Record)) {
                    _targetWithoutPolicy ??= name;
                    PermError = true;
                }
                stopped = VoidPath.Worse(stopped, found.IsVoid ? path.With(name) : path);
                return (null, null);
            }
            var result = Follow(TokenizeSpfRecord(found.Record!).ToArray(), name, path, parents, ipv6);
            parents.Remove(name);
            return result;
        }

        async Task<(TermAnswer Ipv4, TermAnswer Ipv6)> QueryAsync((string Term, string Name) term) {
            if (term.Term == "a") {
                Task<TermAnswer> ipv4Answer = AskAsync(term.Name, DnsRecordType.A);
                Task<TermAnswer> ipv6Answer = AskAsync(term.Name, DnsRecordType.AAAA);
                return (await ipv4Answer, await ipv6Answer);
            }
            // Both kinds of sender ask the same question: exists always looks for an A record.
            TermAnswer answer = await AskAsync(term.Name, term.Term == "mx" ? DnsRecordType.MX : DnsRecordType.A);
            return (answer, answer);
        }

        async Task<TermAnswer> AskAsync(string name, DnsRecordType type) {
            try {
                var (answers, isVoid) = await QueryTermAsync(name, type, cancellationToken);
                return isVoid ? TermAnswer.Void : answers.Any(answer => answer.Type == type) ? TermAnswer.Address : TermAnswer.Other;
            } catch (Exception ex) when (!cancellationToken.IsCancellationRequested) {
                // A lookup that fails says nothing about the name.
                logger?.WriteVerbose("SPF {0} lookup of {1} failed: {2}", type, name, ex.Message);
                return TermAnswer.Failed;
            }
        }
    }

    /// <summary>Whether the prefix length of an <c>a</c> mechanism, as in <c>a:host/0//0</c>, matches every sender of the family.</summary>
    private static bool CoversEveryAddress(string token, bool ipv6) {
        int separator = token.IndexOf("//", StringComparison.Ordinal);
        return ipv6 ? token.EndsWith("//0", StringComparison.Ordinal)
            : (separator < 0 ? token : token.Substring(0, separator)).EndsWith("/0", StringComparison.Ordinal);
    }

    // Address stands for any record of the requested type, and Other for an answer with other records only.
    private enum TermAnswer { Address, Other, Void, Failed }

    private async Task<(DnsAnswer[] Answers, bool IsVoid)> QueryTermAsync(string name, DnsRecordType type, CancellationToken cancellationToken) {
        if (QueryDnsOverride != null) {
            DnsAnswer[] answers = await QueryDnsOverride(name, type).WaitWithCancellation(cancellationToken);
            return (answers, answers.Length == 0);
        }
        return await DnsConfiguration.QueryPolicyTermAsync(name, type, includeAliasesInFilter: true, cancellationToken: cancellationToken);
    }
}
