using System.Collections.Generic;
using System.Linq;

namespace DomainDetective.Reports;

public static partial class AssessmentReportWording {
    /// <summary>One sentence about a comparison, for example "3 changes, 1 for the worse".</summary>
    public static string ChangesVerdict(AssessmentChanges changes) {
        if (changes.Domains.Count == 0) {
            return "The two results have no domain in common.";
        }
        if (changes.Changes.Count == 0) {
            return "Nothing changed.";
        }
        int worse = changes.Changes.Count(static change => change.Direction == ChangeDirection.Worse);
        return Plural(changes.Changes.Count, "change") + (worse == 0 ? ", none for the worse" : $", {worse} for the worse");
    }

    /// <summary>Whether a change is for better or worse, in a word or two.</summary>
    public static string ChangeLabel(CheckChange change) => change.Direction switch {
        ChangeDirection.Worse => "worse",
        ChangeDirection.Better => "better",
        ChangeDirection.Unknown => "not known",
        _ => "different"
    };

    /// <summary>What a comparison had to leave out, one line per domain. Empty when everything was compared.</summary>
    public static IEnumerable<string> ChangesNotCompared(AssessmentChanges changes) {
        foreach (string domain in changes.AddedDomains) {
            yield return $"{domain}: only in the later result";
        }
        foreach (string domain in changes.RemovedDomains) {
            yield return $"{domain}: only in the earlier result";
        }
        foreach (DomainScoreChange domain in changes.Domains.Where(static domain => domain.NotCompared.Count > 0)) {
            yield return $"{domain.Domain}: checked in only one of the results: {string.Join(", ", domain.NotCompared)}";
        }
    }
}
