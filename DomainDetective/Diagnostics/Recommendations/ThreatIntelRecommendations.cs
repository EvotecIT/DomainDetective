using System.Collections.Generic;

namespace DomainDetective.Recommendations;

internal sealed class ThreatIntelRecommendations : IRecommendationProvider {
    public void Register(IDictionary<string, RecommendationAdvice> map) {
        map[ThreatIntelCodes.VirusTotalRiskHigh] = new RecommendationAdvice {
            Code = ThreatIntelCodes.VirusTotalRiskHigh,
            Title = "High VirusTotal risk score",
            Why = "Public reputation feeds flag the domain/IP; this can affect deliverability and user trust.",
            How = "Investigate malicious content, phishing reports, and recent changes. Remediate, then request re-evaluation at the respective services.",
            Links = new [] { "https://www.virustotal.com/gui/home/search" },
            Domain = RecommendationDomain.ThreatIntel,
            Tags = new [] { "reputation" }
        };
        map[ThreatIntelCodes.Listed] = new RecommendationAdvice {
            Code = ThreatIntelCodes.Listed,
            Title = "Listed by a threat intelligence service",
            Why = "Browsers and mail systems use these services to block or warn about domains that spread malware or phishing.",
            How = "Look for injected pages, uploads and compromised accounts, remove them, then ask the service for a review.",
            Links = new [] { "https://search.google.com/search-console/security-issues", "https://urlhaus.abuse.ch/browse/" },
            Domain = RecommendationDomain.ThreatIntel,
            Tags = new [] { "reputation" }
        };
        map[ThreatIntelCodes.NoListings] = new RecommendationAdvice {
            Code = ThreatIntelCodes.NoListings,
            Title = "No threats detected",
            Why = "None of the checked feeds list the domain or IP, indicating a clean reputation.",
            How = "Maintain security hygiene and monitor feeds regularly to keep the reputation clean.",
            Domain = RecommendationDomain.ThreatIntel,
            Tags = new [] { "reputation" }
        };
    }
}

