using System.Collections.Generic;

namespace DomainDetective.Recommendations;

internal sealed class DnsResolverRecommendations : IRecommendationProvider
{
    public void Register(IDictionary<string, RecommendationAdvice> map)
    {
        Add(map, DnsResolverCodes.NoResolvers, "Configure resolvers to ask",
            "The resolver check needs at least one resolver endpoint and one record type.",
            "Set the resolver list (for example udp@1.1.1.1:53, udp@9.9.9.9:53) and the record types, then run the check again.",
            "No view of how public resolvers see the domain.", RecommendationEffort.Low,
            "Each configured resolver returns a reply.");

        Add(map, DnsResolverCodes.ReplyMissing, "A resolver did not reply",
            "A missing reply can be a network problem near the checker, rate limiting, or authoritative servers that the resolver cannot reach.",
            "Run the check again. If the same resolver keeps failing while others answer, check whether your authoritative servers drop or rate-limit its queries.",
            "Users of that resolver may fail to reach the domain.", RecommendationEffort.Low,
            "The resolver replies within the timeout.");

        Add(map, DnsResolverCodes.ReplyTruncated, "A reply stayed truncated",
            "The reply did not fit in UDP and the full answer was not retrieved over TCP.",
            "Make sure the authoritative servers answer over TCP on port 53 and keep large record sets (TXT, DNSKEY) within reasonable sizes.",
            "Clients behind that resolver may get incomplete answers.", RecommendationEffort.Medium,
            "The reply arrives complete, over UDP or after falling back to TCP.");

        Add(map, DnsResolverCodes.ReplyFailed, "A resolver failed to answer",
            "SERVFAIL or REFUSED usually means the resolver could not get a usable answer from the authoritative servers.",
            "Check that every name server answers for the zone, that delegation and glue are correct, and that DNSSEC signatures are valid.",
            "Users of that resolver cannot resolve the domain.", RecommendationEffort.Medium,
            "The resolver returns NOERROR for the name.");

        Add(map, DnsResolverCodes.NameMissing, "A resolver says the name does not exist",
            "NXDOMAIN for a name that should exist points to a broken delegation, a missing record at the apex, or a resolver filtering the name.",
            "Confirm the name resolves at the authoritative servers. If only one resolver says it doesn't exist, check whether that resolver filters the domain.",
            "Users of that resolver cannot reach the domain.", RecommendationEffort.Medium,
            "The resolver returns NOERROR for the name.");

        Add(map, DnsResolverCodes.NameStillResolves, "A retired name still resolves",
            "The name was expected to be gone, but a resolver still returns it.",
            "Remove the remaining records at the authoritative servers and wait for cached answers to expire.",
            "Old services or addresses stay reachable through DNS.", RecommendationEffort.Low,
            "The resolver returns NXDOMAIN for the name.");

        Add(map, DnsResolverCodes.PolicyBlocked, "A resolver blocks the domain",
            "The resolver returned an Extended DNS Error saying the name is blocked, censored, filtered or prohibited by its policy.",
            "Check the resolver operator's lookup or appeal page. A security resolver usually blocks a domain because a threat feed lists it.",
            "Users of that resolver cannot reach the domain.", RecommendationEffort.Medium,
            "The resolver answers the name without a blocking Extended DNS Error.");

        Add(map, DnsResolverCodes.DnssecFailed, "DNSSEC validation failed at a resolver",
            "A validating resolver reported a bogus, expired or missing DNSSEC signature or key, so it refuses to answer.",
            "Check the DS record at the parent, the DNSKEY set and signature expiry. Re-sign the zone or fix the DS record.",
            "Users of validating resolvers cannot resolve the domain.", RecommendationEffort.Medium,
            "Validating resolvers answer with the AD bit set.");

        Add(map, DnsResolverCodes.DnssecNotAuthenticated, "A resolver did not authenticate the answer",
            "The domain is expected to be DNSSEC-signed, but the resolver returned the answer without the AD bit.",
            "Make sure a DS record is published at the parent and the zone's signatures validate.",
            "Answers can be spoofed without detection.", RecommendationEffort.Medium,
            "Validating resolvers answer with the AD bit set.");

        Add(map, DnsResolverCodes.StaleAnswer, "A resolver served a stale answer",
            "The resolver could not refresh the record from the authoritative servers and served an expired copy instead.",
            "Check that the authoritative servers are reachable and answering from different networks.",
            "Changes to the record may not reach users of that resolver.", RecommendationEffort.Low,
            "The resolver returns a fresh answer without a stale Extended DNS Error.");

        Add(map, DnsResolverCodes.AnswersExpected, "Resolvers answer as expected",
            "Every resolver asked returned the expected answer without blocking or DNSSEC errors.",
            "No action needed.",
            "None.", RecommendationEffort.Low,
            "Keep the check running to notice changes.");
    }

    private static void Add(IDictionary<string, RecommendationAdvice> map, string code, string title, string why, string how,
        string impact, RecommendationEffort effort, string verify)
    {
        map[code] = new RecommendationAdvice
        {
            Code = code,
            Title = title,
            Why = why,
            How = how,
            Domain = RecommendationDomain.Infrastructure,
            Tags = new[] { "dns", "resolvers" },
            Impact = impact,
            Effort = effort,
            Verify = verify
        };
    }
}
