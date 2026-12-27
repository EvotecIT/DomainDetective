using System.Collections.Generic;

namespace DomainDetective.Recommendations;

internal sealed class DaneRecommendations : IRecommendationProvider {
    public void Register(IDictionary<string, RecommendationAdvice> map) {
        map[DaneCodes.NoRecords] = new RecommendationAdvice {
            Code = DaneCodes.NoRecords,
            Title = "No DANE TLSA records found",
            Why = "Without DANE, SMTP/HTTPS clients cannot pin certificates via DNSSEC.",
            How = "Publish TLSA records at _<port>._<proto>.<host> with correct usage/selector/matching values.",
            Domain = RecommendationDomain.Tls,
            Tags = new [] { "dane", "tlsa", "dnssec" },
            Impact = "Reduced resilience against MITM for TLS connections.",
            Effort = RecommendationEffort.Medium,
            Verify = "dig _25._tcp.mail.example.com TLSA and validate fields."
        };
        map[DaneCodes.QueryFailed] = new RecommendationAdvice {
            Code = DaneCodes.QueryFailed,
            Title = "DANE DNS query failed",
            Why = "A failed DNS lookup cannot establish whether a service publishes TLSA records.",
            How = "Retry the TLSA or MX lookup and check resolver availability before changing the policy.",
            Domain = RecommendationDomain.Tls,
            Tags = new [] { "dane", "tlsa", "dns" },
            Effort = RecommendationEffort.Low
        };
        map[DaneCodes.UsageNotNumeric] = new RecommendationAdvice {
            Code = DaneCodes.UsageNotNumeric,
            Title = "TLSA usage not numeric",
            Why = "Non-numeric usage prevents clients from interpreting TLSA records.",
            How = "Use 0..3 per RFC 6698/7671 depending on pinning strategy.",
            Domain = RecommendationDomain.Tls,
            Tags = new [] { "dane", "tlsa" }
        };
        map[DaneCodes.UsageInvalid] = new RecommendationAdvice {
            Code = DaneCodes.UsageInvalid,
            Title = "Invalid TLSA usage value",
            Why = "Unsupported usage value breaks DANE validation.",
            How = "Choose one of PKIX-TA(0), PKIX-EE(1), DANE-TA(2), DANE-EE(3).",
            Domain = RecommendationDomain.Tls,
            Tags = new [] { "dane", "tlsa" }
        };
        map[DaneCodes.SelectorNotNumeric] = new RecommendationAdvice {
            Code = DaneCodes.SelectorNotNumeric,
            Title = "TLSA selector not numeric",
            Why = "Non-numeric selector breaks client parsing.",
            How = "Use 0 (Cert) or 1 (SPKI).",
            Domain = RecommendationDomain.Tls,
            Tags = new [] { "dane", "tlsa" }
        };
        map[DaneCodes.SelectorInvalid] = new RecommendationAdvice {
            Code = DaneCodes.SelectorInvalid,
            Title = "Invalid TLSA selector value",
            Why = "Unsupported selector value breaks DANE.",
            How = "Use 0 (full cert) or 1 (SPKI).",
            Domain = RecommendationDomain.Tls,
            Tags = new [] { "dane", "tlsa" }
        };
        map[DaneCodes.MatchingTypeNotNumeric] = new RecommendationAdvice {
            Code = DaneCodes.MatchingTypeNotNumeric,
            Title = "TLSA matching type not numeric",
            Why = "Non-numeric matching type breaks DANE.",
            How = "Use 0 (full), 1 (SHA-256) or 2 (SHA-512).",
            Domain = RecommendationDomain.Tls,
            Tags = new [] { "dane", "tlsa" }
        };
        map[DaneCodes.MatchingTypeInvalid] = new RecommendationAdvice {
            Code = DaneCodes.MatchingTypeInvalid,
            Title = "Invalid TLSA matching type",
            Why = "Unsupported matching type breaks DANE.",
            How = "Use 0, 1 or 2 per spec.",
            Domain = RecommendationDomain.Tls,
            Tags = new [] { "dane", "tlsa" }
        };
        map[DaneCodes.ComboNotRecommended] = new RecommendationAdvice {
            Code = DaneCodes.ComboNotRecommended,
            Title = "Non-recommended TLSA selector/matching combination",
            Why = "Certain combinations are discouraged for SMTP/HTTPS interoperability.",
            How = "Publish 3 1 1 (the key of the server) or 2 0 1 or 2 1 1 (the certificate or key of its issuer).",
            Domain = RecommendationDomain.Tls,
            Tags = new [] { "dane", "tlsa" },
            Verify = "Confirm clients can validate using the published TLSA."
        };

        map[DaneCodes.AlignmentMissingForMx] = new RecommendationAdvice {
            Code = DaneCodes.AlignmentMissingForMx,
            Title = "No TLSA coverage for MX hosts",
            Why = "When using DANE for SMTP, TLSA should exist for each MX endpoint to enable pinning.",
            How = "Publish TLSA at _25._tcp.<mx-host> for all MX targets (or at the parent when appropriate).",
            Domain = RecommendationDomain.Tls,
            Tags = new [] { "dane", "smtp", "mx" },
            Impact = "MTAs cannot validate pinned keys, reducing protection against MITM.",
            Effort = RecommendationEffort.Medium,
            Verify = "dig _25._tcp.<mx-host> TLSA returns records for all MX hosts."
        };

        map[DaneCodes.AlignmentTlsWeak] = new RecommendationAdvice {
            Code = DaneCodes.AlignmentTlsWeak,
            Title = "TLSA present but negotiated TLS is weak",
            Why = "Legacy protocols or invalid certificates undermine the value of DANE pinning.",
            How = "Disable TLS1.0/1.1; ensure valid chains/hostnames; prefer TLS1.2+ (ideally TLS1.3).",
            Domain = RecommendationDomain.Tls,
            Tags = new [] { "dane", "smtp", "tls" },
            Impact = "Receivers may reject connections; pinning provides limited assurance.",
            Effort = RecommendationEffort.Medium,
            Verify = "Re-test STARTTLS; handshake negotiates TLS1.2+ with valid hostname and chain."
        };

        map[DaneCodes.RecordValid] = new RecommendationAdvice {
            Code = DaneCodes.RecordValid,
            Title = "Valid TLSA record published",
            Why = "A well-formed TLSA record enables certificate pinning via DNSSEC.",
            How = "Maintain accurate TLSA records for relevant services and keep them DNSSEC-signed.",
            Domain = RecommendationDomain.Tls,
            Tags = new [] { "dane", "tlsa" },
            Impact = "Strengthens TLS authenticity through DANE.",
            Effort = RecommendationEffort.Low,
            Verify = "dig _25._tcp.example.com TLSA and confirm fields match expectations."
        };

        map[DaneCodes.CertificateMatches] = new RecommendationAdvice {
            Code = DaneCodes.CertificateMatches,
            Title = "TLSA association matches observed certificate material",
            Why = "Observed certificate material matches a published TLSA association.",
            How = "Synchronize TLS certificates with published TLSA records whenever rotating keys.",
            Domain = RecommendationDomain.Tls,
            Tags = new [] { "dane", "tlsa", "cert" },
            Impact = "Identifies matching certificate material; the authentication result supplies the path and name outcome.",
            Effort = RecommendationEffort.Low,
            Verify = "Compare server certificate fingerprint with TLSA record."
        };
        map[DaneCodes.Authenticated] = new RecommendationAdvice {
            Code = DaneCodes.Authenticated,
            Title = "DANE service authentication succeeded",
            Why = "At least one DNSSEC-validated TLSA alternative satisfies its certificate-usage authentication requirements.",
            How = "Keep the service certificate and TLSA alternatives synchronized during rotation.",
            Domain = RecommendationDomain.Tls,
            Tags = new[] { "dane", "tlsa", "dnssec" },
            Links = new[] { "https://www.rfc-editor.org/rfc/rfc7671.html" }
        };
        map[DaneCodes.AuthenticationFailed] = new RecommendationAdvice {
            Code = DaneCodes.AuthenticationFailed,
            Title = "DANE service authentication failed",
            Why = "Every usable TLSA alternative failed the service's certificate, path, or reference-name requirements.",
            How = "Inspect the recorded authentication explanations and correct the certificate chain, service names, or TLSA data.",
            Domain = RecommendationDomain.Tls,
            Tags = new[] { "dane", "tlsa", "cert" },
            Links = new[] { "https://www.rfc-editor.org/rfc/rfc7671.html" }
        };
    }
}
