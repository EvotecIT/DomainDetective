using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using DomainDetective.Reports;
using static DomainDetective.Reports.AssessmentReportWording;
using HtmlForgeX;

namespace DomainDetective.Reports.Html;

public static partial class AssessmentHtmlReport {
    private static void RenderGuidance(Content row, CheckAssessment check) {
        var narrative = check.Narrative;
        bool needsFix = check.Outcome is CheckOutcome.Error or CheckOutcome.Warning;
        string? why = narrative?.WhyItMatters;
        List<string> remediations = narrative?.Remediations.Where(static r => !string.IsNullOrWhiteSpace(r)).ToList() ?? new List<string>();
        if (remediations.Count == 0 && needsFix && !string.IsNullOrWhiteSpace(check.Remediation)) remediations.Add(check.Remediation!);
        List<CheckGuidance> recommendations = needsFix ? check.Recommendations : new List<CheckGuidance>();
        // Recommendations are specific to what this run found; narrative remediations are generic, so they are only
        // the fallback.
        if (recommendations.Count > 0) remediations.Clear();
        if (string.IsNullOrWhiteSpace(why) && remediations.Count == 0 && recommendations.Count == 0 && check.References.Count == 0) return;

        row.Section(needsFix ? "How to fix" : "Guidance", section => {
            section.Icon = Icons.Tool;
            if (!string.IsNullOrWhiteSpace(why)) section.Text(why!);
            if (needsFix) foreach (string remediation in remediations) section.Text(remediation);
            if (recommendations.Count > 0) {
                section.Columns(columns => {
                    foreach (CheckGuidance advice in recommendations) {
                        columns.Card(advice.Title, card => {
                            card.Span = recommendations.Count == 1 ? 12 : 6;
                            if (!string.IsNullOrWhiteSpace(advice.How) && !string.Equals(advice.How, advice.Title, StringComparison.Ordinal)) card.Text(advice.How!);
                            if (!string.IsNullOrWhiteSpace(advice.Why) && !string.Equals(advice.Why, advice.Title, StringComparison.Ordinal)) card.Text(advice.Why!, Quiet);
                            if (!string.IsNullOrWhiteSpace(advice.Verify)) card.Text("Verify: " + advice.Verify, Quiet);
                        });
                    }
                });
            }
            foreach (string reference in check.References) {
                bool web = Uri.TryCreate(reference, UriKind.Absolute, out Uri? uri) && (uri.Scheme == Uri.UriSchemeHttps || uri.Scheme == Uri.UriSchemeHttp);
                if (web) section.Link(reference, uri!.AbsoluteUri);
                else section.Text(reference, Quiet);
            }
        });
    }

    private static void RenderEvidence(Content row, CheckAssessment check) {
        if (check.Facts.Count == 0 && check.Evidence.Count == 0 && check.Highlights.Count == 0) return;
        row.Section("Evidence", section => {
            section.Icon = Icons.FileText;
            foreach (string highlight in check.Highlights) section.Text(highlight);
            if (check.Facts.Count > 0) {
                section.Facts(facts => {
                    foreach (CheckFact fact in check.Facts) facts.Fact(fact.Label, fact.Value);
                });
            }
            foreach (CheckEvidence evidence in check.Evidence) {
                section.Section(evidence.Title, part => {
                    switch (evidence.Kind) {
                        case CheckEvidenceKind.Code:
                            part.CodeBlock(evidence.Text ?? string.Empty, static code => code.Wrap = true);
                            break;
                        case CheckEvidenceKind.List:
                            part.CodeBlock(string.Join("\n", evidence.Items), static code => code.Wrap = true);
                            break;
                        case CheckEvidenceKind.Table:
                            part.Table(evidence.Rows, table => {
                                table.Label = evidence.Title;
                                for (int i = 0; i < evidence.Columns.Count; i++) {
                                    int index = i;
                                    table.Column(evidence.Columns[index], cells => Cell(cells, index));
                                }
                            });
                            break;
                    }
                    if (evidence.Omitted > 0) part.Text($"{evidence.Omitted.ToString("N0", CultureInfo.InvariantCulture)} more not shown.", Quiet);
                });
            }
        });
    }

    private static string MetricCaption(CheckMetric metric)
        => string.IsNullOrWhiteSpace(metric.Note) ? metric.Label : metric.Label + " · " + metric.Note;

    private static Tone MetricTone(MetricState state) => state switch {
        MetricState.Good => Tone.Success,
        MetricState.Warning => Tone.Warning,
        MetricState.Error => Tone.Danger,
        _ => Tone.None
    };

    private static Tone OutcomeTone(CheckOutcome outcome) => outcome switch {
        CheckOutcome.Error => Tone.Danger,
        CheckOutcome.Warning => Tone.Warning,
        // An evidence gap reads as neutral, not as a warning.
        CheckOutcome.Incomplete => Tone.Muted,
        CheckOutcome.Pass => Tone.Success,
        _ => Tone.Info
    };

    private static Tone FindingTone(CheckFinding finding) => finding.IsEvidenceGap ? Tone.Muted : finding.Severity switch {
        AssessmentSeverity.Error => Tone.Danger,
        AssessmentSeverity.Warning => Tone.Warning,
        _ => Tone.Info
    };

    private static Tone ScoreTone(int? score) => score switch {
        null => Tone.Muted,
        >= 90 => Tone.Success,
        >= 75 => Tone.Warning,
        >= 50 => GradedTones.High,
        _ => Tone.Danger
    };

    private static int AreaIndex(AnalysisArea area) {
        for (int i = 0; i < DomainAssessmentCatalog.AreaOrder.Count; i++) {
            if (DomainAssessmentCatalog.AreaOrder[i] == area) return i;
        }
        return int.MaxValue;
    }
}
