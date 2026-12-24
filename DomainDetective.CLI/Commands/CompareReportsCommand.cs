using System.Text.Json;
using DomainDetective.Reports;
using DomainDetective.Reports.Console;
using DomainDetective.Reports.Html;

namespace DomainDetective.CLI.Commands;

/// <summary>Shows what changed between two saved results of the same domains.</summary>
internal sealed class CompareReportsCommand {
    public sealed class Settings {
        public string Previous { get; set; } = string.Empty;

        public string Current { get; set; } = string.Empty;

        public bool Json { get; set; }

        public string? HtmlPath { get; set; }

        /// <summary>Exit with a failure code when something got worse, for scheduled runs.</summary>
        public bool FailOnWorse { get; set; }
    }

    public Task<int> ExecuteAsync(Settings settings, CancellationToken cancellationToken) {
        if (!string.IsNullOrWhiteSpace(settings.HtmlPath) && new[] { settings.Previous, settings.Current }.Any(path =>
            string.Equals(Path.GetFullPath(path), Path.GetFullPath(settings.HtmlPath), StringComparison.OrdinalIgnoreCase))) {
            throw new CliUsageException("--html would overwrite one of the results. Use another file name.");
        }
        DomainAssessmentReport previous = Read(settings.Previous);
        DomainAssessmentReport current = Read(settings.Current);
        cancellationToken.ThrowIfCancellationRequested();
        AssessmentChanges changes = AssessmentComparer.Compare(previous, current);
        if (changes.Domains.Count == 0) {
            throw new CliUsageException("The two results have no domain in common.");
        }
        if (!string.IsNullOrWhiteSpace(settings.HtmlPath)) {
            AssessmentHtmlReport.Generate(settings.HtmlPath, current, new AssessmentHtmlOptions { Previous = previous });
            CliOutput.Note($"HTML report written: {settings.HtmlPath}");
        }
        if (settings.Json) {
            Console.WriteLine(DomainAssessmentJson.Serialize(changes));
        } else {
            Terminal.Write(AssessmentChangesConsoleView.Build(changes));
        }
        bool worse = changes.Changes.Any(static change => change.Direction == ChangeDirection.Worse);
        return Task.FromResult(settings.FailOnWorse && worse ? ExitCode.Failure : ExitCode.Success);
    }

    private static DomainAssessmentReport Read(string path) {
        try {
            DomainAssessmentReport? report = DomainAssessmentJson.Deserialize(File.ReadAllText(path));
            return report?.Domains.Count > 0 ? report
                : throw new CliUsageException($"{path} holds no saved result. Create one with: report <domain> --save-result <path>");
        } catch (JsonException ex) {
            throw new CliUsageException($"{path} is not a saved result: {ex.Message}");
        } catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) {
            throw new CliUsageException(ex.Message);
        }
    }
}
