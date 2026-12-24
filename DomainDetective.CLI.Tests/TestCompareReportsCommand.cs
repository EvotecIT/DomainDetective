using System.Text.Json;
using DomainDetective.CLI.Commands;
using DomainDetective.Reports;
using DomainDetective.Views;

namespace DomainDetective.CLI.Tests;

[Collection("HttpListener")]
public sealed class TestCompareReportsCommand {
    [Fact]
    public async Task SavedResultsCanBeCompared() {
        string directory = Path.Combine(Path.GetTempPath(), "dd-compare-" + Guid.NewGuid().ToString("N"));
        string before = Path.Combine(directory, "before.json"), after = Path.Combine(directory, "after.json");
        try {
            await SaveAsync(before);
            await SaveAsync(after, new Assessment { Severity = AssessmentSeverity.Error, Code = "Test.Broken", Message = "The record is broken." });

            using (var output = new ConsoleCapture()) {
                Assert.Equal(0, await Program.CreateApp().RunAsync(new[] { "compare", before, after, "--json" }));
                using JsonDocument json = JsonDocument.Parse(output.Results);
                Assert.Equal("Worse", Assert.Single(json.RootElement.GetProperty("changes").EnumerateArray()).GetProperty("direction").GetString());
            }
            using (new ConsoleCapture()) {
                Assert.Equal(1, await Program.CreateApp().RunAsync(new[] { "compare", before, after, "--fail-on-worse" }));
                Assert.Equal(0, await Program.CreateApp().RunAsync(new[] { "compare", after, before, "--fail-on-worse" }));
            }

            using (var output = new ConsoleCapture()) {
                Assert.Equal(2, await Program.CreateApp().RunAsync(new[] { "compare", before, after, "--html", after }));
                Assert.Contains("--html", output.Messages, StringComparison.Ordinal);
            }

            File.WriteAllText(before, "{\"SpfAnalysis\":{}}");
            using (var output = new ConsoleCapture()) {
                Assert.Equal(2, await Program.CreateApp().RunAsync(new[] { "compare", before, after }));
                Assert.Contains("--save-result", output.Messages, StringComparison.Ordinal);
            }
        } finally {
            if (Directory.Exists(directory)) { Directory.Delete(directory, true); }
        }

        async Task SaveAsync(string path, params Assessment[] findings) => await GenerateReportCommand.ExportReportsAsync(
            new GenerateReportCommand.Settings {
                Domain = "example.test", Formats = new[] { "markdown" }, OutputPath = Path.ChangeExtension(path, ".md"), ResultPath = path, OpenInBrowser = false
            }, new object[] { new SpfRecordInfo { Subject = "example.test", Check = HealthCheckType.SPF, Assessments = findings } });
    }
}
