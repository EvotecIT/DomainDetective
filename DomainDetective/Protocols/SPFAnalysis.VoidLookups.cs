using DnsClientX;
using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading.Tasks;

namespace DomainDetective;

public partial class SpfAnalysis {
    // RFC 7208, section 4.6.4: more lookups without an answer than this end in a permanent error.
    private const int MaxVoidLookups = 2;

    private readonly List<(string Term, string Name)> _addressTerms = new();

    /// <summary>
    /// Names in the SPF policy and its includes that resolve to nothing. Names that contain macros or depend on the sender,
    /// as with <c>ptr</c>, are not looked up.
    /// </summary>
    public List<string> VoidLookups { get; private set; } = new();

    /// <summary>Whether evaluating the whole policy takes more than the two void lookups that receivers allow.</summary>
    public bool ExceedsVoidLookups => VoidLookups.Count > MaxVoidLookups;

    /// <summary>Remembers a mechanism whose name has to resolve.</summary>
    private void AddAddressTerm(string token, string? currentDomain) {
        string term = token.StartsWith("exists:", StringComparison.OrdinalIgnoreCase) ? "exists"
            : token.StartsWith("mx", StringComparison.OrdinalIgnoreCase) ? "mx"
            : token.StartsWith("a", StringComparison.OrdinalIgnoreCase) ? "a" : string.Empty;
        string? name = ExtractMechanismDomain(token) is { Length: > 0 } explicitName ? explicitName : currentDomain;
        if (term.Length > 0 && !string.IsNullOrWhiteSpace(name) && name!.IndexOf('%') < 0) {
            _addressTerms.Add((term, name.TrimEnd('.')));
        }
    }

    private async Task FindVoidLookupsAsync(InternalLogger? logger) {
        // Each mechanism costs its own lookup, but the same question only has to be asked once here.
        var answers = _addressTerms.Distinct().ToDictionary(static term => term, IsVoidAsync);
        await Task.WhenAll(answers.Values);
        VoidLookups.AddRange(_addressTerms.Where(term => answers[term].Result).Select(static term => term.Name));
        if (ExceedsVoidLookups) {
            logger?.WriteWarningCode(SpfCodes.VoidLookupsExceeded, "SPF policy needs {0} lookups that find nothing, more than the {1} that receivers allow: {2}",
                VoidLookups.Count, MaxVoidLookups, string.Join(", ", VoidLookups.Distinct(StringComparer.OrdinalIgnoreCase)));
        }

        async Task<bool> IsVoidAsync((string Term, string Name) term) {
            DnsRecordType[] types = term.Term switch {
                "mx" => new[] { DnsRecordType.MX },
                "exists" => new[] { DnsRecordType.A },
                // The sender's address decides which of the two is asked for, so only a name without both is void for everyone.
                _ => new[] { DnsRecordType.A, DnsRecordType.AAAA }
            };
            try {
                foreach (DnsRecordType type in types) {
                    DnsAnswer[] found = QueryDnsOverride != null ? await QueryDnsOverride(term.Name, type) : await DnsConfiguration.QueryPolicyDNS(term.Name, type);
                    if (found.Any(answer => answer.Type == type)) {
                        return false;
                    }
                }
                return true;
            } catch (Exception ex) when (ex is not OutOfMemoryException) {
                // A lookup that fails says nothing about the name.
                logger?.WriteVerbose("SPF {0} lookup of {1} failed: {2}", term.Term, term.Name, ex.Message);
                return false;
            }
        }
    }
}
