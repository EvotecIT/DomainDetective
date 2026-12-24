using DomainDetective.Reports;
using DomainDetective.Reports.Console;
using DomainDetective.Views;

namespace DomainDetective.CLI;

/// <summary>Shows finished checks as the assessment report, the same view and verdicts as Show-DDSecurityReport.</summary>
internal static class SecurityReportView {
    /// <summary>Writes one report over every domain that was checked, or opens it when asked to and a person is at the terminal.</summary>
    /// <param name="runs">Finished checks.</param>
    /// <param name="browse">Opens the report to look around in when a person is at the terminal.</param>
    /// <param name="details">Adds everything known about each check below the report.</param>
    /// <param name="unicode">Shows internationalized names in Unicode rather than punycode.</param>
    /// <param name="cancellationToken">Closes the browser.</param>
    internal static void Write(IEnumerable<DomainHealthCheck> runs, bool browse = false, bool details = false, bool unicode = false, CancellationToken cancellationToken = default) {
        var items = new List<object>();
        foreach (DomainHealthCheck health in runs) {
            var errors = new List<string>();
            items.AddRange(Converters.ConvertChecks(health, errors: errors));
            foreach (string error in errors) {
                CliOutput.Warning($"Report evidence is incomplete: {error}");
            }
        }
        DomainAssessmentReport report = DomainAssessmentBuilder.Build(items);
        if (unicode) {
            foreach (DomainAssessment domain in report.Domains) {
                domain.Domain = CliHelpers.ToUnicode(domain.Domain);
            }
        }
        if (browse && AssessmentConsoleBrowser.IsAvailable) {
            AssessmentConsoleBrowser.Run(report, cancellationToken: cancellationToken);
        } else if (report.Domains.Count > 0) {
            var page = new Rows { Gap = 1 }.Add(AssessmentConsoleReport.Build(report));
            if (details) {
                page.Add(CheckConsoleView.Details(report));
            }
            Terminal.Write(page);
        }
    }

    /// <summary>Writes the result of a single check.</summary>
    internal static void WriteCheck(object view, string title) =>
        Terminal.Write(CheckConsoleView.Build(view, title) ?? throw new InvalidOperationException($"No result to show for {title}."));
}
