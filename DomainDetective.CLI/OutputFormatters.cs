using System;
using System.Collections.Generic;
using System.Linq;
using System.Reflection;
using DomainDetective.Reports;
using DomainDetective.Views;

namespace DomainDetective.CLI;

internal static class OutputFormatters {
    /// <summary>Whether a check finished; a run that never recorded its checks counts as finished.</summary>
    internal static bool HasCompletedCheck(DomainHealthCheck health, HealthCheckType check) =>
        !health.VerificationCompleted.HasValue || health.VerificationCompletedChecks.Contains(check);

    /// <summary>Writes one line per check: its status and what was found.</summary>
    internal static void FormatAsSelectedSummary(DomainHealthCheck health, HealthCheckType[] checks, ISet<HealthCheckType> completed) {
        var analyses = health.GetAnalysisMap();
        var table = new Table { RecordViewRows = 0 }.Column("Check").Column("Status").Column("Key findings");
        foreach (var check in checks) {
            if (!completed.Contains(check)) {
                table.Row(check.ToString(), TableCell.ForStatus(StatusKind.Warn, "Incomplete"), "Collected evidence may be partial.");
                continue;
            }
            analyses.TryGetValue(check, out var analysis);
            var (status, summary) = SummarizeAnalysis(analysis);
            status = ReportStatus(health, check) ?? status;
            table.Row(check.ToString(), StatusCell(status), Markup.Escape(summary));
        }
        Terminal.Write(table);
    }

    /// <summary>The status the report gives this check, so the summary and the report never disagree.</summary>
    private static string? ReportStatus(DomainHealthCheck health, HealthCheckType check) {
        var views = Converters.ConvertChecks(health, new[] { check });
        var assessment = DomainAssessmentBuilder.Build(views, new DomainAssessmentOptions { NameWithoutDomain = "domain" })
            .Domains.SelectMany(static domain => domain.Checks).FirstOrDefault(item => item.Check == check);
        return assessment?.Outcome switch {
            CheckOutcome.Pass => "OK",
            CheckOutcome.Warning => "Warning",
            CheckOutcome.Error => "Error",
            CheckOutcome.Incomplete => "Incomplete",
            CheckOutcome.Info => "Info",
            _ => null
        };
    }

    private static TableCell StatusCell(string status) => status switch {
        "OK" => TableCell.ForStatus(StatusKind.Pass, "OK"),
        "Warning" => TableCell.ForStatus(StatusKind.Warn, "Warning"),
        "Incomplete" => TableCell.ForStatus(StatusKind.Warn, "Incomplete"),
        "Error" => TableCell.ForStatus(StatusKind.Fail, "Error"),
        _ => Markup.Escape(status)
    };

    private static (string Status, string Summary) SummarizeAnalysis(object? analysis) {
        // WEBSITE is already a composed core view in the analysis map.
        if (analysis is WebsiteInfo website) { return (website.Status, website.Summary); }
        var status = "Collected";
        var summary = "See check details for collected evidence.";
        if (analysis != null) {
            // Adapt existing typed core views instead of duplicating their status policy.
            var converter = typeof(Converters).GetMethod(nameof(Converters.Convert), new[] { analysis.GetType() });
            if (converter != null) {
                try {
                    var view = converter.Invoke(null, new[] { analysis });
                    if (view is System.Collections.IEnumerable items && view is not string) {
                        var rows = items.Cast<object>().Select(item => (
                            Status: ViewValue(item, "Status") ?? "Collected",
                            Summary: string.Join(": ", new[] { ViewValue(item, "Selector"), ViewValue(item, "Summary") }
                                .Where(value => !string.IsNullOrWhiteSpace(value))))).ToArray();
                        status = rows.Any(row => row.Status == "Error") ? "Error"
                            : rows.Any(row => row.Status == "Warning") ? "Warning"
                            : rows.Length > 0 && rows.All(row => row.Status == "OK") ? "OK" : "Collected";
                        summary = rows.Length == 0 ? "No selector results." : string.Join("; ", rows.Select(row => row.Summary));
                    } else {
                        status = ViewValue(view, "Status") ?? status;
                        summary = ViewValue(view, "Summary") ?? summary;
                    }
                } catch (TargetInvocationException) {
                    status = "Summary unavailable";
                }
            } else if (analysis is IHasAssessments assessed) {
                int errors = assessed.Assessments.Count(item => item.Severity == AssessmentSeverity.Error);
                int warnings = assessed.Assessments.Count(item => item.Severity == AssessmentSeverity.Warning);
                status = errors > 0 ? "Error" : warnings > 0 ? "Warning" : "Collected";
                summary = $"{errors} errors, {warnings} warnings";
            }
        }
        return (status, summary);
    }

    private static string? ViewValue(object? view, string property) =>
        view?.GetType().GetProperty(property)?.GetValue(view)?.ToString();
}
