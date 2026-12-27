using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Text;
using DomainDetective.Narratives;

namespace DomainDetective.Reports;

/// <summary>
/// Makes text from DNS records and servers safe to show. Word, Excel and PDF files cannot hold control characters, and in
/// a terminal they could move the cursor or change colors. They are shown as their number instead of being dropped.
/// </summary>
internal static class AssessmentText {
    internal static string Clean(string text) {
        int first = 0;
        while (first < text.Length && IsAllowed(text, first)) first++;
        if (first == text.Length) return text;
        var clean = new StringBuilder(text, 0, first, text.Length + 8);
        for (int i = first; i < text.Length; i++) {
            if (IsAllowed(text, i)) clean.Append(text[i]);
            else clean.Append("\\u").Append(((int)text[i]).ToString("X4", CultureInfo.InvariantCulture));
        }
        return clean.ToString();
    }

    private static bool IsAllowed(string text, int index) {
        char c = text[index];
        if (c is '\t' or '\n' or '\r') return true;
        if (char.IsControl(c) || c is '\uFFFE' or '\uFFFF') return false;
        if (char.IsHighSurrogate(c)) return index + 1 < text.Length && char.IsLowSurrogate(text[index + 1]);
        return !char.IsLowSurrogate(c) || index > 0 && char.IsHighSurrogate(text[index - 1]);
    }

    private static string? Optional(string? text) => text == null ? null : Clean(text);

    private static void Clean(List<string> texts) {
        for (int i = 0; i < texts.Count; i++) {
            if (texts[i] != null) texts[i] = Clean(texts[i]);
        }
    }

    /// <summary>Cleans everything a report shows.</summary>
    internal static void Clean(DomainAssessmentReport report) {
        report.Title = Clean(report.Title);
        foreach (DomainAssessment domain in report.Domains) {
            domain.Domain = Clean(domain.Domain);
            foreach (CheckAssessment check in domain.Checks) Clean(check);
        }
    }

    private static void Clean(CheckAssessment check) {
        check.Summary = Optional(check.Summary);
        Clean(check.Positives);
        Clean(check.Highlights);
        Clean(check.References);
        foreach (CheckFinding finding in check.Findings) {
            finding.Message = Clean(finding.Message);
            finding.Target = Optional(finding.Target);
        }
        foreach (CheckMetric metric in check.Metrics) {
            metric.Label = Clean(metric.Label);
            metric.Value = Clean(metric.Value);
            metric.Note = Optional(metric.Note);
        }
        foreach (CheckFact fact in check.Facts) {
            fact.Label = Clean(fact.Label);
            fact.Value = Clean(fact.Value);
        }
        foreach (CheckEvidence evidence in check.Evidence) {
            evidence.Title = Clean(evidence.Title);
            evidence.Text = Optional(evidence.Text);
            Clean(evidence.Items);
            Clean(evidence.Columns);
            foreach (List<string> row in evidence.Rows) Clean(row);
        }
        foreach (CheckGuidance advice in check.Recommendations) {
            advice.Title = Clean(advice.Title);
            advice.Why = Optional(advice.Why);
            advice.How = Optional(advice.How);
            advice.Impact = Optional(advice.Impact);
            advice.Verify = Optional(advice.Verify);
        }
        if (check.Narrative is { } narrative) check.Narrative = Clean(narrative);
    }

    // A narrative can belong to the view it came from, so a changed one is a copy.
    private static NarrativeSections Clean(NarrativeSections source) {
        static List<string> Copy(List<string>? texts) => (texts ?? new List<string>()).Select(static text => Clean(text ?? string.Empty)).ToList();
        return new NarrativeSections {
            Title = Clean(source.Title ?? string.Empty), Subtitle = Clean(source.Subtitle ?? string.Empty),
            Category = Clean(source.Category ?? string.Empty), Keywords = Clean(source.Keywords ?? string.Empty),
            Creator = Clean(source.Creator ?? string.Empty), Introduction = Clean(source.Introduction ?? string.Empty),
            WhyItMatters = Clean(source.WhyItMatters ?? string.Empty), Highlights = Copy(source.Highlights),
            Details = Copy(source.Details), References = Copy(source.References), Positives = Copy(source.Positives),
            Negatives = Copy(source.Negatives), Remediations = Copy(source.Remediations)
        };
    }
}
