using System.Collections.Generic;

namespace DomainDetective.Recommendations;

internal sealed class CertificateHttpRecommendations : IRecommendationProvider {
    public void Register(IDictionary<string, RecommendationAdvice> map) {
        map[CertificateHttpCodes.FetchFailed] = new RecommendationAdvice {
            Code = CertificateHttpCodes.FetchFailed,
            Title = "Failed to retrieve TLS certificate",
            Why = "Could not read server certificate, preventing validation of HTTPS posture.",
            How = "Verify endpoint availability and TLS handshake. Check firewall, SNI, and protocol/cipher support.",
            Domain = RecommendationDomain.Tls,
            Tags = new [] { "tls", "https", "certificate" },
            Impact = "TLS posture unknown; clients may fail to connect securely.",
            Effort = RecommendationEffort.Medium,
            Verify = "Connect with OpenSSL/curl; confirm certificate and chain are presented."
        };
        map[CertificateHttpCodes.ConnectFailed] = new RecommendationAdvice {
            Code = CertificateHttpCodes.ConnectFailed,
            Title = "HTTPS connection failed",
            Why = "Network or TLS negotiation failed; certificate and security headers could not be inspected.",
            How = "Ensure port 443 is reachable, ALPN configured correctly, and server supports TLS 1.2/1.3.",
            Domain = RecommendationDomain.Tls,
            Tags = new [] { "https", "tls" },
            Impact = "Clients may be unable to establish secure connections.",
            Effort = RecommendationEffort.Low,
            Verify = "Retry with curl -v --tlsv1.2 and verify successful HTTP 200 over TLS."
        };
        map[CertificateHttpCodes.Expired] = new RecommendationAdvice {
            Code = CertificateHttpCodes.Expired,
            Title = "Replace the expired certificate",
            Why = "Clients reject a certificate after its end date.",
            How = "Renew the certificate and install it on every server that uses it. Automate renewal so it happens well before the end date.",
            Domain = RecommendationDomain.Tls,
            Tags = new [] { "tls", "https", "certificate" },
            Impact = "Browsers show a full-page warning and other clients refuse to connect.",
            Effort = RecommendationEffort.Low,
            Verify = "Run the check again and confirm that the new end date is shown."
        };
        map[CertificateHttpCodes.HostnameMismatch] = new RecommendationAdvice {
            Code = CertificateHttpCodes.HostnameMismatch,
            Title = "Use a certificate that covers this host name",
            Why = "Clients accept a certificate only for the names it lists.",
            How = "Issue a certificate with this host name in its subject alternative names, or correct the server name configuration that selects the certificate.",
            Domain = RecommendationDomain.Tls,
            Tags = new [] { "tls", "https", "certificate" },
            Impact = "Browsers show a full-page warning and other clients refuse to connect.",
            Effort = RecommendationEffort.Low,
            Verify = "Run the check again and confirm that the host name matches."
        };
        map[CertificateHttpCodes.Revoked] = new RecommendationAdvice {
            Code = CertificateHttpCodes.Revoked,
            Title = "Replace the revoked certificate",
            Why = "The certificate authority withdrew this certificate before its end date.",
            How = "Find out why it was revoked, create a new private key and install a newly issued certificate.",
            Domain = RecommendationDomain.Tls,
            Tags = new [] { "tls", "https", "certificate" },
            Impact = "Clients that check revocation refuse to connect.",
            Effort = RecommendationEffort.Low,
            Verify = "Run the check again and confirm that the certificate is no longer revoked."
        };
        map[CertificateHttpCodes.Untrusted] = new RecommendationAdvice {
            Code = CertificateHttpCodes.Untrusted,
            Title = "Serve a certificate chain that clients trust",
            Why = "Clients accept a certificate only when its chain leads to an authority they trust.",
            How = "Install the full chain, including the intermediate certificates, from a publicly trusted authority. A private authority must be installed on every client.",
            Domain = RecommendationDomain.Tls,
            Tags = new [] { "tls", "https", "certificate" },
            Impact = "Browsers show a full-page warning and other clients refuse to connect.",
            Effort = RecommendationEffort.Low,
            Verify = "Run openssl s_client -showcerts and confirm that the chain verifies."
        };

        // Positive signals (informational)
        map[CertificateHttpCodes.ChainValid] = new RecommendationAdvice {
            Code = CertificateHttpCodes.ChainValid,
            Title = "Certificate chain valid",
            Why = "A complete, trusted certificate chain allows clients to verify server identity.",
            How = "Continue monitoring certificate expiration and intermediate CA trust.",
            Domain = RecommendationDomain.Tls,
            Tags = new [] { "tls", "certificate" },
            Impact = "Users see no trust warnings when connecting over HTTPS.",
            Effort = RecommendationEffort.Low,
            Verify = "Run openssl s_client -showcerts and confirm the chain verifies without errors."
        };
        map[CertificateHttpCodes.MissingIntermediate] = new RecommendationAdvice {
            Code = CertificateHttpCodes.MissingIntermediate,
            Title = "Send the intermediate certificate",
            Why = "Clients need every certificate between the server certificate and a root they trust. Some browsers fetch or remember a missing one, which hides the problem.",
            How = "Install the full chain file from the certificate authority (often called fullchain) instead of the server certificate alone, then reload the server.",
            Links = new [] { "https://www.rfc-editor.org/rfc/rfc5246#section-7.4.2" },
            Domain = RecommendationDomain.Tls,
            Tags = new [] { "tls", "https", "certificate" },
            Impact = "Scripts, API clients, mobile apps and monitoring tools may refuse to connect.",
            Effort = RecommendationEffort.Low,
            Verify = "Run openssl s_client -showcerts and confirm that the intermediate certificate is listed."
        };
        map[CertificateHttpCodes.ContentTypeValid] = new RecommendationAdvice {
            Code = CertificateHttpCodes.ContentTypeValid,
            Title = "Serves certificate with correct content type",
            Why = "Proper Content-Type headers ensure automated tools parse certificate responses reliably.",
            How = "Keep the endpoint configured to return application/pem-certificate-chain or application/x-pem-file.",
            Domain = RecommendationDomain.Tls,
            Tags = new [] { "tls", "https", "content-type" },
            Impact = "Clients can download certificates programmatically without additional handling.",
            Effort = RecommendationEffort.Low,
            Verify = "Fetch the certificate URL and inspect the Content-Type header."
        };
    }
}

