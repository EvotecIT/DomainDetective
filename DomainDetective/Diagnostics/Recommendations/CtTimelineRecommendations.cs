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
        map[CtTimelineCodes.UnexpectedIssuer] = new RecommendationAdvice
        {
            Code = CtTimelineCodes.UnexpectedIssuer,
            Title = "Find out who requested certificates from other issuers",
            Why = "A certificate from an authority you do not use lets its holder pose as your site until it expires. It can also be a forgotten service or a hosting provider that requests its own certificates.",
            How = "Look up each certificate by its serial number and ask who runs the name. If nobody requested it, ask the authority to revoke it and check who controls the DNS records and the web server. " +
                "If it is legitimate, add its authority to the CAA record, or to the list of expected issuers when you check against one. You can also move the name to an authority you already use.",
            Links = new[] { "https://www.rfc-editor.org/rfc/rfc8659" },
            Domain = RecommendationDomain.Tls,
            Tags = new[] { "tls", "certificates", "caa", "ct" },
            Impact = "Finds certificates that others may hold for your names.",
            Effort = RecommendationEffort.Low,
            Verify = "Every valid certificate in certificate transparency comes from an authority in the CAA record or in your list of expected issuers."
        };
    }

    private static string Schedule()
        => string.Join(", ", CertificateLifetimeSchedule.Steps.Skip(1).Select(static step => $"{step.MaximumValidityDays} days from {step.EffectiveText}"));
}
