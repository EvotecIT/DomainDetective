using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;

namespace DomainDetective;

/// <summary>Whether a website's served chain is affected by Chrome's distrust of P-256 CA keys.</summary>
public enum ChromeP256Verdict {
    /// <summary>No chain was observed, so nothing can be said.</summary>
    NotEvaluated,
    /// <summary>The chain does not end in a publicly trusted root; Chrome Root Store policy does not apply.</summary>
    NotPublic,
    /// <summary>A public chain with no CA certificate on an EC P-256 key.</summary>
    NotAffected,
    /// <summary>A public chain through a CA certificate with an EC P-256 key.</summary>
    Affected
}

/// <summary>
/// Chrome's distrust of CA certificates with EC P-256 keys, for HTTPS website certificates. The verdict reads only the
/// observed chain: any intermediate, cross-certificate or root with a P-256 key in a public chain makes the site
/// affected, and the leaf's own key never decides it. The date and every sentence about the policy live here.
/// </summary>
public static class ChromeP256Exposure {
    /// <summary>The day Chrome stops trusting P-256 CA keys in chains that end in a Chrome Root Store root.</summary>
    public static DateTime DistrustDateUtc => CertificateAnalysis.ChromeP256CaDistrustDateUtc;

    /// <summary>The date as reports print it.</summary>
    public static string DistrustDateText => DistrustDateUtc.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture);

    /// <summary>What happens and to whom.</summary>
    public static string Impact =>
        $"From {DistrustDateText} Chrome stops trusting HTTPS chains that pass through a CA certificate with an EC P-256 key and end in a Chrome Root Store root. " +
        "Affected websites will be distrusted in Chrome from that date unless their chain changes. The leaf's own key does not decide it.";

    /// <summary>What the domain owner has to do.</summary>
    public static string OwnerAction =>
        "Ask the CA or hosting provider when they issue from an RSA or P-384 chain, then renew the certificate once they have and install the full new chain before " + DistrustDateText + ".";

    /// <summary>Evaluates one website certificate analysis; <paramref name="ca"/> is the P-256 CA nearest the leaf.</summary>
    public static ChromeP256Verdict Evaluate(CertificateAnalysis? analysis, out CertificateChainKey? ca) {
        ca = null;
        return analysis == null ? ChromeP256Verdict.NotEvaluated : Evaluate(analysis.ChainKeys, analysis.ChainsToPublicRoot, out ca);
    }

    /// <summary>Evaluates a described chain, server certificate first; <paramref name="ca"/> is the P-256 CA nearest the leaf.</summary>
    /// <param name="chainKeys">The chain as <see cref="CertificateChainKeyInspector.Describe"/> returns it.</param>
    /// <param name="chainsToPublicRoot">Whether the chain ends in a publicly trusted root.</param>
    /// <param name="ca">The P-256 CA certificate nearest the leaf, when affected.</param>
    public static ChromeP256Verdict Evaluate(IReadOnlyList<CertificateChainKey> chainKeys, bool? chainsToPublicRoot, out CertificateChainKey? ca) {
        ca = null;
        if (chainKeys == null || chainKeys.Count == 0) return ChromeP256Verdict.NotEvaluated;
        if (chainsToPublicRoot != true) return ChromeP256Verdict.NotPublic;
        ca = chainKeys.FirstOrDefault(key => CertificateChainKeyInspector.IsPublicP256CaKey(key, chainsToPublicRoot));
        return ca == null ? ChromeP256Verdict.NotAffected : ChromeP256Verdict.Affected;
    }

    /// <summary>The verdict for one domain's website certificate, ready to summarize.</summary>
    public static ChromeP256Site Site(string domain, CertificateAnalysis? analysis) {
        ChromeP256Verdict verdict = Evaluate(analysis, out CertificateChainKey? ca);
        return ChromeP256Site.For(domain, verdict, ca);
    }

    /// <summary>The verdict for one domain from its certificate view, which carries the verdict and the chain.</summary>
    public static ChromeP256Site Site(string domain, DomainDetective.Views.CertificateInfo certificate) {
        if (certificate == null) throw new ArgumentNullException(nameof(certificate));
        var site = new ChromeP256Site { Domain = domain, Verdict = certificate.ChromeP256Verdict };
        if (certificate.ChromeP256Verdict == ChromeP256Verdict.Affected
            && certificate.ChainCertificates.FirstOrDefault(static entry => entry.Position > 0 && entry.IsP256CaKey) is { } ca) {
            site.CaName = ca.Name;
            site.CaRole = ca.Role;
            site.CaKey = ca.Key;
            site.CaThumbprint = ca.Thumbprint;
            site.CaNotAfterUtc = ca.Expires;
        }
        return site;
    }

    /// <summary>Names a CA certificate as reports print it: role, name, key, thumbprint and expiry.</summary>
    public static string DescribeCa(CertificateChainKey ca) =>
        $"{(ca.Role == CertificateChainRole.Root ? "root" : "intermediate")} {ca.Name} ({ca.Key.DisplayName}, SHA-1 {ca.Thumbprint}, expires {ca.NotAfterUtc.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture)})";

    /// <summary>One line for a website: the verdict and, when affected, the CA that causes it.</summary>
    public static string DescribeVerdict(ChromeP256Verdict verdict, CertificateChainKey? ca) => verdict switch {
        ChromeP256Verdict.Affected when ca != null => $"Served through {DescribeCa(ca)}; distrusted in Chrome from {DistrustDateText} unless the chain changes.",
        ChromeP256Verdict.NotAffected => "No CA certificate in the chain has an EC P-256 key.",
        ChromeP256Verdict.NotPublic => "The chain does not end in a publicly trusted root, so Chrome Root Store policy does not apply.",
        _ => "No chain was observed."
    };

    /// <summary>Summarizes many websites: the affected ones grouped by the CA certificate that causes it.</summary>
    /// <param name="sites">One verdict per domain; repeated domains count once, the first wins.</param>
    public static ChromeP256Summary Summarize(IEnumerable<ChromeP256Site> sites) {
        if (sites == null) throw new ArgumentNullException(nameof(sites));
        var summary = new ChromeP256Summary();
        var groups = new Dictionary<string, ChromeP256CaGroup>(StringComparer.OrdinalIgnoreCase);
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (ChromeP256Site site in sites) {
            if (site == null || string.IsNullOrWhiteSpace(site.Domain) || !seen.Add(site.Domain)) continue;
            summary.Domains++;
            switch (site.Verdict) {
                case ChromeP256Verdict.Affected:
                    summary.Affected++;
                    string key = string.IsNullOrEmpty(site.CaThumbprint) ? site.CaName ?? string.Empty : site.CaThumbprint!;
                    if (!groups.TryGetValue(key, out ChromeP256CaGroup? group)) {
                        group = new ChromeP256CaGroup {
                            Name = site.CaName ?? "Unknown CA",
                            Role = site.CaRole ?? string.Empty,
                            Key = site.CaKey ?? "EC P-256",
                            Thumbprint = site.CaThumbprint ?? string.Empty,
                            NotAfterUtc = site.CaNotAfterUtc ?? default
                        };
                        groups[key] = group;
                    }
                    group.Domains.Add(site.Domain);
                    break;
                case ChromeP256Verdict.NotAffected: summary.NotAffected++; break;
                case ChromeP256Verdict.NotPublic: summary.NotPublic++; break;
                default: summary.NotEvaluated++; break;
            }
        }
        summary.Groups = groups.Values
            .OrderByDescending(static group => group.Domains.Count)
            .ThenBy(static group => group.Name, StringComparer.OrdinalIgnoreCase)
            .ToList();
        foreach (ChromeP256CaGroup group in summary.Groups) group.Domains.Sort(StringComparer.OrdinalIgnoreCase);
        return summary;
    }
}

/// <summary>One domain's website certificate verdict and, when affected, the CA certificate that causes it.</summary>
public sealed class ChromeP256Site {
    /// <summary>Domain the website belongs to.</summary>
    public string Domain { get; set; } = string.Empty;
    /// <summary>Verdict from the observed chain.</summary>
    public ChromeP256Verdict Verdict { get; set; }
    /// <summary>P-256 CA certificate nearest the leaf.</summary>
    public string? CaName { get; set; }
    /// <summary>Intermediate or Root.</summary>
    public string? CaRole { get; set; }
    /// <summary>CA key, such as EC P-256.</summary>
    public string? CaKey { get; set; }
    /// <summary>CA SHA-1 thumbprint.</summary>
    public string? CaThumbprint { get; set; }
    /// <summary>CA expiry.</summary>
    public DateTime? CaNotAfterUtc { get; set; }

    internal static ChromeP256Site For(string domain, ChromeP256Verdict verdict, CertificateChainKey? ca) => new() {
        Domain = domain,
        Verdict = verdict,
        CaName = ca?.Name,
        CaRole = ca == null ? null : ca.Role == CertificateChainRole.Root ? "Root" : "Intermediate",
        CaKey = ca?.Key.DisplayName,
        CaThumbprint = ca?.Thumbprint,
        CaNotAfterUtc = ca?.NotAfterUtc
    };
}

/// <summary>Websites across a run, by their Chrome P-256 CA key verdict.</summary>
public sealed class ChromeP256Summary {
    /// <summary>Domains with a website certificate result.</summary>
    public int Domains { get; set; }
    /// <summary>Domains served through a P-256 CA key in a public chain.</summary>
    public int Affected { get; set; }
    /// <summary>Domains on public chains without a P-256 CA key.</summary>
    public int NotAffected { get; set; }
    /// <summary>Domains whose chain does not end in a publicly trusted root.</summary>
    public int NotPublic { get; set; }
    /// <summary>Domains where no chain was observed.</summary>
    public int NotEvaluated { get; set; }
    /// <summary>Affected domains by the CA certificate nearest their leaf.</summary>
    public List<ChromeP256CaGroup> Groups { get; set; } = new();

    /// <summary>The answer in one line, such as "3 of 10 domains are served through a P-256 CA key".</summary>
    public string Headline => Affected == 0
        ? $"None of {Domains.ToString("N0", CultureInfo.InvariantCulture)} {(Domains == 1 ? "domain is" : "domains are")} served through a P-256 CA key"
        : $"{Affected.ToString("N0", CultureInfo.InvariantCulture)} of {Domains.ToString("N0", CultureInfo.InvariantCulture)} {(Domains == 1 ? "domain is" : "domains are")} served through a P-256 CA key";
}

/// <summary>A CA certificate with an EC P-256 key and the domains served through it.</summary>
public sealed class ChromeP256CaGroup {
    /// <summary>CA name.</summary>
    public string Name { get; set; } = string.Empty;
    /// <summary>Intermediate or Root.</summary>
    public string Role { get; set; } = string.Empty;
    /// <summary>Key, such as EC P-256.</summary>
    public string Key { get; set; } = string.Empty;
    /// <summary>SHA-1 thumbprint.</summary>
    public string Thumbprint { get; set; } = string.Empty;
    /// <summary>Expiry of the CA certificate.</summary>
    public DateTime NotAfterUtc { get; set; }
    /// <summary>Domains served through it.</summary>
    public List<string> Domains { get; set; } = new();
}
