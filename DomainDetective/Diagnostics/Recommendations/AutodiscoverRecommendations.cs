using System.Collections.Generic;

namespace DomainDetective.Recommendations;

internal sealed class AutodiscoverRecommendations : IRecommendationProvider {
    public void Register(IDictionary<string, RecommendationAdvice> map) {
        map[AutodiscoverCodes.CheckFailed] = new RecommendationAdvice {
            Code = AutodiscoverCodes.CheckFailed,
            Title = "Autodiscover does not answer",
            Why = "DNS sends mail clients to an Autodiscover service, but none of the addresses that clients try returned an Autodiscover response.",
            How = "Check that the service runs and has a valid certificate, or remove the DNS records if it is no longer used.",
            Domain = RecommendationDomain.EmailAuth,
            Tags = new [] { "autodiscover", "http" },
            Impact = "Mail clients cannot find their settings and may wait or ask the user.",
            Effort = RecommendationEffort.Low,
            Verify = "Run the check again and confirm that it finds the service. A sign-in request (401) from Exchange or Microsoft 365 is enough."
        };
        map[AutodiscoverCodes.DnsLookupFailed] = new RecommendationAdvice {
            Code = AutodiscoverCodes.DnsLookupFailed,
            Title = "Autodiscover DNS lookup failed",
            Why = "The DNS server returned an error instead of an answer, so nothing shows whether the domain has Autodiscover records.",
            How = "Run the check again or use another DNS server. If the error stays, check the name servers of the domain.",
            Domain = RecommendationDomain.EmailAuth,
            Tags = new [] { "autodiscover", "dns" },
            Impact = "Mail clients that get the same error cannot find their settings.",
            Effort = RecommendationEffort.Low,
            Verify = "The lookup returns a record, or says that there is none."
        };
        map[AutodiscoverCodes.BadSrvTarget] = new RecommendationAdvice {
            Code = AutodiscoverCodes.BadSrvTarget,
            Title = "Fix SRV target host",
            Why = "SRV should point at a valid hostname serving Autodiscover.",
            How = "Set the SRV target to a resolvable host that responds on HTTPS 443.",
            Domain = RecommendationDomain.EmailAuth,
            Tags = new [] { "autodiscover", "dns", "srv" },
            Impact = "Autodiscover resolution may fail.",
            Effort = RecommendationEffort.Low,
            Verify = "SRV target resolves and serves Autodiscover over HTTPS."
        };
        map[AutodiscoverCodes.BadAutoconfigTarget] = new RecommendationAdvice {
            Code = AutodiscoverCodes.BadAutoconfigTarget,
            Title = "Fix autoconfig CNAME target",
            Why = "CNAME should reference a valid, resolvable host.",
            How = "Point autoconfig.<domain> to a valid vendor/service hostname.",
            Domain = RecommendationDomain.EmailAuth,
            Tags = new [] { "autodiscover", "dns" },
            Impact = "Autoconfig discovery may fail.",
            Effort = RecommendationEffort.Low,
            Verify = "CNAME target resolves and serves expected content."
        };
        map[AutodiscoverCodes.BadAutodiscoverTarget] = new RecommendationAdvice {
            Code = AutodiscoverCodes.BadAutodiscoverTarget,
            Title = "Fix autodiscover CNAME target",
            Why = "Target must be a valid Autodiscover endpoint.",
            How = "Update target to a resolvable endpoint that responds on 443.",
            Domain = RecommendationDomain.EmailAuth,
            Tags = new [] { "autodiscover", "dns" },
            Impact = "Client discovery may fail or misroute.",
            Effort = RecommendationEffort.Low,
            Verify = "Target resolves and validates over HTTPS."
        };
        map[AutodiscoverCodes.Office365FlowFailed] = new RecommendationAdvice {
            Code = AutodiscoverCodes.Office365FlowFailed,
            Title = "Office 365 Autodiscover redirected but HTTP flow failed",
            Why = "CNAME points to outlook.com indicating Microsoft 365, but the Autodiscover HTTP flow reached no service.",
            How = "Allow HTTPS with SNI to outlook.com endpoints; disable TLS interception or captive portals; verify redirects reach autodiscover-s.outlook.com.",
            Domain = RecommendationDomain.EmailAuth,
            Tags = new [] { "autodiscover", "office365", "tls", "network" },
            Impact = "Outlook/clients may fail automatic configuration.",
            Effort = RecommendationEffort.Medium,
            Verify = "GET https://autodiscover.<domain>/autodiscover/autodiscover.xml follows redirects to outlook.com and gets a sign-in request (401) or Autodiscover XML (200)."
        };
        map[AutodiscoverCodes.EndpointDiscovered] = new RecommendationAdvice {
            Code = AutodiscoverCodes.EndpointDiscovered,
            Title = "Autodiscover endpoint discovered",
            Why = "A request without an account reached the Autodiscover service. Asking for a sign-in is normal, and so are service errors and redirects.",
            How = "Maintain DNS hints and HTTPS availability so clients continue to reach the service.",
            Domain = RecommendationDomain.EmailAuth,
            Tags = new [] { "autodiscover", "http" },
            Impact = "Service reachability is observed; authenticated mailbox configuration remains unverified.",
            Effort = RecommendationEffort.Low,
            Verify = "Repeat Autodiscover check and confirm an endpoint responds successfully."
        };
        map[AutodiscoverCodes.XmlValid] = new RecommendationAdvice {
            Code = AutodiscoverCodes.XmlValid,
            Title = "Autodiscover service response recognized",
            Why = "The XML contains a recognized settings, redirect or error response. Anonymous service recognition does not prove authenticated mailbox settings.",
            How = "Keep the Autodiscover implementation and TLS configuration up to date.",
            Domain = RecommendationDomain.EmailAuth,
            Tags = new [] { "autodiscover", "xml" },
            Impact = "Confirms the service response format; mailbox authentication and usable client settings require separate validation.",
            Effort = RecommendationEffort.Low,
            Verify = "Confirm a recognized settings, redirect or error response, then validate mailbox configuration with an authenticated client."
        };
        map[AutodiscoverCodes.JsonValid] = new RecommendationAdvice {
            Code = AutodiscoverCodes.JsonValid,
            Title = "Autodiscover JSON candidate found",
            Why = "Outlook v2 JSON supplied a candidate URL; the subsequent HTTP/XML request must confirm the service.",
            How = "Ensure the Microsoft discovery service remains reachable over HTTPS.",
            Domain = RecommendationDomain.EmailAuth,
            Tags = new [] { "autodiscover", "json" },
            Impact = "A candidate fallback was observed; service availability and authenticated client configuration remain unverified.",
            Effort = RecommendationEffort.Low,
            Verify = "https://autodiscover-s.outlook.com/autodiscover/autodiscover.json/v1.0/user@<domain>?Protocol=AutodiscoverV1 returns endpoint URL."
        };
    }
}
