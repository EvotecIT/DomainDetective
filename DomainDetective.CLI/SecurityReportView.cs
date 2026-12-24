using DomainDetective.Reports;
using DomainDetective.Reports.Console;
using DomainDetective.Views;

namespace DomainDetective.CLI;

/// <summary>Shows finished checks as the assessment report, the same view and verdicts as Show-DDSecurityReport.</summary>
internal static class SecurityReportView {
    /// <summary>Writes one report over every domain that was checked, or opens it when asked to and a person is at the terminal.</summary>
    internal static void Write(IEnumerable<DomainHealthCheck> runs, bool browse = false, CancellationToken cancellationToken = default) {
        var items = new List<object>();
        foreach (DomainHealthCheck health in runs) {
            var errors = new List<string>();
            items.AddRange(Converters.ConvertChecks(health, errors: errors));
            foreach (string error in errors) {
                CliOutput.Warning($"Report evidence is incomplete: {error}");
            }
        }
        DomainAssessmentReport report = DomainAssessmentBuilder.Build(items);
        if (browse && AssessmentConsoleBrowser.IsAvailable) {
            AssessmentConsoleBrowser.Run(report, cancellationToken: cancellationToken);
        } else if (report.Domains.Count > 0) {
            Terminal.Write(AssessmentConsoleReport.Build(report));
        }
    }
}
