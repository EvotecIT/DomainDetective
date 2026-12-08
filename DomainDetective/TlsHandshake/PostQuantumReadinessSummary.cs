using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;

namespace DomainDetective;

/// <summary>Post-quantum key exchange readiness across several domains, for batch output and reports.</summary>
public sealed class PostQuantumReadinessSummary {
    /// <summary>Gets the domains whose endpoint negotiated a post-quantum group.</summary>
    public List<string> Supported { get; } = new();

    /// <summary>Gets the domains whose endpoint answered with a classical group or an older TLS version, with the short reason.</summary>
    public List<(string Domain, string Reason)> NotSupported { get; } = new();

    /// <summary>Gets the domains whose endpoint failed a ClientHello offering X25519MLKEM768 but accepted a classical one.</summary>
    public List<string> HybridHelloRejected { get; } = new();

    /// <summary>Gets the number of domains whose endpoint did not answer the probe.</summary>
    public int Unknown { get; private set; }

    /// <summary>Gets the number of domains whose endpoint still accepts TLS 1.2 or older.</summary>
    public int Tls12OrOlderOffered { get; private set; }

    /// <summary>Gets the number of domains with an answer: supported, not supported or rejected.</summary>
    public int Evaluated => Supported.Count + NotSupported.Count + HybridHelloRejected.Count;

    /// <summary>Gets the one-line answer, such as "3 of 5 domains negotiate post-quantum key exchange".</summary>
    public string Headline => Evaluated == 0
        ? "No domain answered the post-quantum key exchange probe"
        : $"{N(Supported.Count)} of {N(Evaluated)} domains negotiate post-quantum key exchange (X25519MLKEM768)";

    /// <summary>
    /// Summarizes post-quantum results by domain. Results that were not probed are skipped, and a domain seen more than once
    /// (for example in a certificate and a website check) counts once, using its first answered result.
    /// </summary>
    /// <param name="results">Domain and probe result pairs.</param>
    public static PostQuantumReadinessSummary Summarize(IEnumerable<(string Domain, PostQuantumKeyExchange Result)> results) {
        if (results == null) throw new ArgumentNullException(nameof(results));
        var summary = new PostQuantumReadinessSummary();
        var byDomain = results
            .Where(static item => item.Result != null && item.Result.Status != PostQuantumKeyExchangeStatus.NotEvaluated)
            .GroupBy(static item => item.Domain, StringComparer.OrdinalIgnoreCase)
            .Select(static group => group.FirstOrDefault(static item => item.Result.Status != PostQuantumKeyExchangeStatus.Unknown) is { Result: not null } answered
                ? answered
                : group.First());
        foreach (var (domain, result) in byDomain) {
            switch (result.Status) {
                case PostQuantumKeyExchangeStatus.Supported:
                    summary.Supported.Add(domain);
                    break;
                case PostQuantumKeyExchangeStatus.NotSupported when result.HybridHelloRejected:
                    summary.HybridHelloRejected.Add(domain);
                    break;
                case PostQuantumKeyExchangeStatus.NotSupported:
                    summary.NotSupported.Add((domain, Reason(result)));
                    break;
                case PostQuantumKeyExchangeStatus.Unknown:
                    summary.Unknown++;
                    break;
                default:
                    continue;
            }
            if (result.Tls12OrOlderOffered == true) { summary.Tls12OrOlderOffered++; }
        }
        return summary;
    }

    private static string Reason(PostQuantumKeyExchange result) =>
        result.NegotiatedVersion != null && result.NegotiatedVersion != "TLS 1.3" ? result.NegotiatedVersion + " only"
        : result.SelectedGroup ?? "classical";

    private static string N(int value) => value.ToString("N0", CultureInfo.InvariantCulture);
}
