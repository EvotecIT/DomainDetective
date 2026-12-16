using System;
using System.Collections.Generic;
using System.Linq;

namespace DomainDetective.Providers.Endpoint;

/// <summary>A ranked decision for one technical function. Lower-scoring alternatives remain available for review.</summary>
public sealed class EndpointProviderDecision {
    internal EndpointProviderDecision(IReadOnlyList<EndpointAttributionCandidate> ranked) {
        Candidates = ranked;
        var eligible = ranked.Where(candidate => candidate.EligibleAsPrimary).ToArray();
        if (eligible.Length == 0) {
            return;
        }

        var first = eligible[0];
        foreach (var other in eligible.Skip(1)) {
            if (string.Equals(first.ProviderId, other.ProviderId, StringComparison.OrdinalIgnoreCase) &&
                string.Equals(first.ServiceId, other.ServiceId, StringComparison.OrdinalIgnoreCase)) {
                continue;
            }

            HasCompetingEvidence = true;
            if (Math.Abs(first.Score - other.Score) < 0.000001d) {
                IsAmbiguous = true;
                return;
            }
        }

        Primary = first;
    }

    /// <summary>Leading eligible candidate when the highest score is unambiguous.</summary>
    public EndpointAttributionCandidate? Primary { get; }

    /// <summary>All observed candidates including those below the confidence threshold.</summary>
    public IReadOnlyList<EndpointAttributionCandidate> Candidates { get; }

    /// <summary>Multiple distinct eligible services have evidence for this function.</summary>
    public bool HasCompetingEvidence { get; }

    /// <summary>Distinct eligible services tied for the highest score.</summary>
    public bool IsAmbiguous { get; }
}
