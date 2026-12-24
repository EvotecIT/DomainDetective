using System;
using System.Collections.Generic;

namespace DomainDetective;

/// <summary>Names that certificate authorities accept in CAA records, by the issuer written in their certificates.</summary>
internal static class CertificateCaaIdentities {
    // Several brands are issued by another authority: ZeroSSL by Sectigo, Cloudflare by DigiCert or SSL.com.
    private static readonly Dictionary<string, string[]> ByFamily = new(StringComparer.Ordinal) {
        ["LetsEncrypt"] = new[] { "letsencrypt.org" },
        ["DigiCert"] = new[] {
            "digicert.com", "www.digicert.com", "digicert.ne.jp", "cybertrust.ne.jp", "symantec.com", "geotrust.com", "rapidssl.com", "thawte.com",
            "quovadisglobal.com", "www.quovadisglobal.com"
        },
        ["Sectigo"] = new[] { "sectigo.com", "comodo.com", "comodoca.com", "usertrust.com", "trust-provider.com", "entrust.net", "affirmtrust.com" },
        ["GlobalSign"] = new[] { "globalsign.com" },
        ["GoogleTrustServices"] = new[] { "pki.goog", "google.com" },
        ["AmazonTrustServices"] = new[] { "amazon.com", "amazontrust.com", "awstrust.com", "amazonaws.com", "aws.amazon.com" },
        ["Cloudflare"] = new[] { "digicert.com", "ssl.com" },
        ["Microsoft"] = new[] { "microsoft.com", "digicert.com" },
        ["GoDaddy"] = new[] { "godaddy.com", "starfieldtech.com" },
        ["ZeroSsl"] = new[] { "sectigo.com", "comodoca.com", "comodo.com", "usertrust.com", "trust-provider.com" },
        ["Buypass"] = new[] { "buypass.com", "buypass.no" },
        ["Entrust"] = new[] { "entrust.net", "affirmtrust.com", "sectigo.com", "ssl.com" },
        ["SslDotCom"] = new[] { "ssl.com" }
    };

    /// <summary>The names the issuer accepts. Empty when the issuer is not known, so nothing can be said about CAA.</summary>
    internal static IReadOnlyList<string> For(CertificateIssuerIdentity issuer) =>
        issuer.AuthorityFamily != null && ByFamily.TryGetValue(issuer.AuthorityFamily, out string[]? names) ? names : Array.Empty<string>();
}
