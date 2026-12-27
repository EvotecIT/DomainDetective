using System.Collections.Generic;

namespace DomainDetective.Recommendations;

internal sealed class DnsHealthRecommendations : IRecommendationProvider {
    public void Register(IDictionary<string, RecommendationAdvice> map) {
        map[DnsHealthCodes.CoverageIncomplete] = new RecommendationAdvice {
            Code = DnsHealthCodes.CoverageIncomplete,
            Title = "Authoritative DNS comparison has incomplete evidence",
            Why = "Unanswered probes or missing nameserver addresses cannot establish consistency.",
            How = "Check IPv4/IPv6 reachability and DNS access, then repeat the comparison with complete coverage.",
            Domain = RecommendationDomain.Infrastructure,
            Tags = new[] { "dns", "coverage" }
        };
        map[DnsHealthCodes.QueryFailed] = new RecommendationAdvice {
            Code = DnsHealthCodes.QueryFailed,
            Title = "Authoritative probe returned a DNS error or non-authoritative response",
            Why = "A received reply does not necessarily provide authoritative zone data.",
            How = "Check authoritative service configuration and the recorded response code.",
            Domain = RecommendationDomain.Infrastructure,
            Tags = new[] { "dns", "authority" }
        };
        map[DnsHealthCodes.SoaSerialSkew] = new RecommendationAdvice {
            Code = DnsHealthCodes.SoaSerialSkew,
            Title = "SOA serial numbers differ across NS",
            Why = "Authoritative name servers should serve identical zone data. Serial skew indicates replication or update lag.",
            How = "Ensure zone transfers/notifications complete. Verify primary/secondary synchronization and check for hidden primaries.",
            Links = new [] { "https://datatracker.ietf.org/doc/html/rfc1035" },
            Domain = RecommendationDomain.Infrastructure,
            Tags = new [] { "dns", "soa", "consistency" },
            Impact = "Clients may see inconsistent answers; DNSSEC signatures may not match if records differ.",
            Effort = RecommendationEffort.Medium,
            Verify = "Query SOA serial from each NS and confirm they match.",
        };
        map[DnsHealthCodes.Ipv6NotUsed] = new RecommendationAdvice {
            Code = DnsHealthCodes.Ipv6NotUsed,
            Title = "Name servers were not asked over IPv6",
            Why = "The computer that ran the check has no IPv6 connection, so nothing is known about the IPv6 addresses of the name servers.",
            How = "Repeat the check from a network with IPv6 to cover those addresses.",
            Domain = RecommendationDomain.Infrastructure,
            Tags = new [] { "dns", "ipv6" }
        };
        map[DnsHealthCodes.ApexInconsistent] = new RecommendationAdvice {
            Code = DnsHealthCodes.ApexInconsistent,
            Title = "A/AAAA answers for apex differ across NS",
            Why = "Load balancing by DNS returns different addresses on purpose. Without it, the servers hold different copies of the zone.",
            How = "Check zone contents on each nameserver; ensure updates are applied consistently and caches cleared.",
            Links = new [] { "https://datatracker.ietf.org/doc/html/rfc1034" },
            Domain = RecommendationDomain.Infrastructure,
            Tags = new [] { "dns", "consistency" },
            Impact = "Resolvers may receive different data depending on which NS they query.",
            Effort = RecommendationEffort.Medium,
            Verify = "Query A/AAAA for the zone apex via each authoritative server and compare.",
        };
        map[DnsHealthCodes.SoaSerialConsistent] = new RecommendationAdvice {
            Code = DnsHealthCodes.SoaSerialConsistent,
            Title = "SOA serial numbers consistent across NS",
            Why = "Matching SOA serials show zone data is synchronized among authoritative servers.",
            Domain = RecommendationDomain.Infrastructure,
            Tags = new [] { "dns", "soa", "consistency" }
        };
        map[DnsHealthCodes.ServersResponsive] = new RecommendationAdvice {
            Code = DnsHealthCodes.ServersResponsive,
            Title = "Authoritative name servers responded to queries",
            Why = "Responsive authoritative servers improve resolver reliability and confidence.",
            Domain = RecommendationDomain.Infrastructure,
            Tags = new [] { "dns", "ns", "availability" }
        };
    }
}
