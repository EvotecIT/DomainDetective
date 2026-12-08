using System.Collections.Generic;
using System.Linq;

namespace DomainDetective.Recommendations;

internal sealed class CtTimelineRecommendations : IRecommendationProvider
{
    public void Register(IDictionary<string, RecommendationAdvice> map)
    {
        map[CtTimelineCodes.ManualRenewal] = new RecommendationAdvice
        {
            Code = CtTimelineCodes.ManualRenewal,
            Title = "Automate certificates that are renewed by hand",
            Why = "Public TLS certificate lifetimes are shrinking under the CA/Browser Forum schedule (" + Schedule() + "). " +
                "A certificate renewed by hand about once a year will need several renewals a year, and every missed one is an outage.",
            How = "Move each series renewed by hand to ACME or the CA's own automation on the server, load balancer or hosting panel that serves the name. " +
                "Start with the names whose certificate expires first.",
            Links = new[] { CertificateLifetimeSchedule.SourceUrl },
            Domain = RecommendationDomain.Tls,
            Tags = new[] { "tls", "certificates", "automation", "acme" },
            Impact = "Keeps certificates renewed as the maximum lifetime keeps dropping.",
            Effort = RecommendationEffort.Medium,
            Verify = "The next certificate in each series appears in certificate transparency without anyone requesting it, well before the previous one expires."
        };
    }

    private static string Schedule()
        => string.Join(", ", CertificateLifetimeSchedule.Steps.Skip(1).Select(static step => $"{step.MaximumValidityDays} days from {step.EffectiveText}"));
}
