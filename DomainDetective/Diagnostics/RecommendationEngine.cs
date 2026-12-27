using System;
using System.Collections.Generic;
using System.Linq;

namespace DomainDetective;

/// <summary>Provides recommendation view functionality.</summary>
public sealed class RecommendationView {
    /// <summary>Gets or sets the code value.</summary>
    public string Code { get; init; } = string.Empty;
    /// <summary>Gets or sets the advice value.</summary>
    public RecommendationAdvice Advice { get; init; } = new RecommendationAdvice();
    /// <summary>Gets or sets the max severity value.</summary>
    public AssessmentSeverity MaxSeverity { get; init; }
    /// <summary>Gets or sets the category value.</summary>
    public string Category { get; init; } = string.Empty;
    /// <summary>Gets or sets the targets value.</summary>
    public IReadOnlyCollection<string> Targets { get; init; } = Array.Empty<string>();
    /// <summary>Gets or sets the instances value.</summary>
    public IReadOnlyList<Assessment> Instances { get; init; } = Array.Empty<Assessment>();
}

/// <summary>
/// Provides helpers to convert Assessments into actionable recommendation views.
/// Lives in the core library for reuse by CLI, PowerShell and reports.
/// </summary>
public static class RecommendationEngine {
    /// <summary>
    /// Returns unique recommendations (by code) for a set of assessments.
    /// Falls back to assessment message for unmapped codes.
    /// </summary>
    public static IReadOnlyList<RecommendationAdvice> From(IEnumerable<Assessment> assessments) {
        var set = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var list = new List<RecommendationAdvice>();
        foreach (var a in assessments) {
            var code = a.Code ?? string.Empty;
            if (code.Length == 0) {
                // Skip uncoded assessments from uniqueness, but still include as-is
                list.Add(RecommendationCatalog.For(a));
                continue;
            }
            if (set.Add(code)) {
                list.Add(RecommendationCatalog.For(a));
            }
        }
        return list;
    }

    /// <summary>
    /// Returns recommendations for non-Info assessments (i.e., actionable problems to fix).
    /// </summary>
    public static IReadOnlyList<RecommendationAdvice> FromProblems(IEnumerable<Assessment> assessments)
        => From(assessments?.Where(a => a != null && a.Severity != AssessmentSeverity.Info) 
                   ?? Array.Empty<Assessment>());

    /// <summary>
    /// Returns recommendations for Info-level assessments (i.e., positive posture signals).
    /// </summary>
    public static IReadOnlyList<RecommendationAdvice> FromPositives(IEnumerable<Assessment> assessments)
        => From(assessments?.Where(IsPositive) ?? Array.Empty<Assessment>());

    /// <summary>Whether a finding is good news. A check that could not be finished is no problem of the domain, but no good news either.</summary>
    internal static bool IsPositive(Assessment? assessment) => assessment is { Severity: AssessmentSeverity.Info }
        && !UnfinishedCodes.Any(ending => assessment.Code?.EndsWith(ending, StringComparison.OrdinalIgnoreCase) == true);

    // Codes of checks without a result end in one of these.
    private static readonly string[] UnfinishedCodes = { "NotChecked", "NotVerified", "Incomplete", "Unknown", "NotUsed" };

    /// <summary>
    /// Groups assessments by code and returns a summary view of each recommendation
    /// with severity, category and instance targets.
    /// </summary>
    public static IReadOnlyList<RecommendationView> GroupByCode(IEnumerable<Assessment> assessments) {
        // Group primarily by code; when code is missing, synthesize a stable key
        // from normalized recommendation title/how so duplicates merge across domains.
        static string Normalize(string? s) {
            if (s == null || string.IsNullOrWhiteSpace(s)) return string.Empty;
            var span = s.Trim().ToLowerInvariant();
            // Collapse whitespace and strip trivial punctuation for stability
            span = System.Text.RegularExpressions.Regex.Replace(span, "\n|\r", " ");
            span = System.Text.RegularExpressions.Regex.Replace(span, @"\s+", " ");
            // Note: leave uncommon dashes as-is to avoid compile-time escape quirks here
            span = span.Replace(";", "").Replace(",", "").Replace(":", "").Replace(".", "");
            return span;
        }

        var groups = assessments
            .GroupBy(a => {
                var code = a.Code ?? string.Empty;
                if (!string.IsNullOrWhiteSpace(code)) return code;
                var advice = RecommendationCatalog.For(a);
                var key = $"{advice.Domain}|{Normalize(advice.Title)}|{Normalize(advice.How)}";
                return key;
            }, StringComparer.OrdinalIgnoreCase);
        var result = new List<RecommendationView>();
        foreach (var g in groups) {
            var instances = g.ToList();
            var first = instances[0];
            var advice = RecommendationCatalog.For(first);
            var maxSeverity = instances.Max(a => a.Severity);
            var category = first.Category ?? string.Empty;
            var targets = instances
                .Select(a => a.Target)
                .Where(t => !string.IsNullOrWhiteSpace(t))
                .Select(t => t!)
                .Distinct(StringComparer.OrdinalIgnoreCase)
                .ToArray();
            result.Add(new RecommendationView {
                Code = g.Key,
                Advice = advice,
                MaxSeverity = maxSeverity,
                Category = category,
                Targets = targets,
                Instances = instances
            });
        }
        return result
            .OrderByDescending(r => r.MaxSeverity)
            .ThenBy(r => r.Category)
            .ThenBy(r => r.Code)
            .ToList();
    }
}

