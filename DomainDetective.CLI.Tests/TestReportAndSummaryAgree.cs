using DomainDetective.CLI.Commands;
using DomainDetective.Reports;
using DomainDetective.Views;

namespace DomainDetective.CLI.Tests;

[Collection("HttpListener")]
public class TestReportAndSummaryAgree {
    [Fact]
    public async Task SummaryShowsTheStatusOfTheReport() {
        using var health = new DomainHealthCheck();
        health.DnsConfiguration.QueryDnsResponseOverride = (_, _, _) =>
            Task.FromResult(new DnsClientX.DnsResponse { Status = DnsClientX.DnsResponseCode.NoError });
        var checks = new[] { HealthCheckType.CAA, HealthCheckType.SPF, HealthCheckType.TLSRPT };
        await health.Verify("fixture.example", checks);
        var report = DomainAssessmentBuilder.Build(Converters.ConvertChecks(health)).Domains.Single();
        using var output = new ConsoleCapture(160);
        OutputFormatters.FormatAsSelectedSummary(health, checks, health.VerificationCompletedChecks.ToHashSet());
        foreach (var check in checks) {
            string expected = report.Checks.Single(item => item.Check == check).Outcome switch {
                CheckOutcome.Pass => "OK", CheckOutcome.Info => "Info", CheckOutcome.Warning => "Warning", CheckOutcome.Error => "Error", _ => "Incomplete"
            };
            Assert.Contains(output.Results.Split('\n'), line => line.Contains(check.ToString()) && line.Contains(expected));
        }
    }

    [Fact]
    public async Task ResultIsSavedEvenWhenTheReportCannotBeWritten() {
        string root = Path.Combine(Path.GetTempPath(), "dd-save-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(Path.Combine(root, "report.html"));
        string result = Path.Combine(root, "result.json");
        try {
            var settings = new GenerateReportCommand.Settings {
                Domain = "example.com", Formats = new[] { "html" }, OutputPath = Path.Combine(root, "report.html"), ResultPath = result, OpenInBrowser = false
            };
            // The folder where the report should go is a file.
            Directory.Delete(settings.OutputPath);
            File.WriteAllText(Path.Combine(root, "file"), string.Empty);
            settings.OutputPath = Path.Combine(root, "report.html");
            Directory.CreateDirectory(settings.OutputPath + Path.DirectorySeparatorChar + "keep");
            await Record.ExceptionAsync(() => GenerateReportCommand.ExportReportsAsync(settings, new object[] {
                new SpfRecordInfo { Check = HealthCheckType.SPF, Subject = "example.com", SpfRecordExists = true }
            }));
            Assert.True(File.Exists(result));
        } finally {
            Directory.Delete(root, true);
        }
    }

    [Fact]
    public async Task UnknownDnsEndpointNumberIsRejected() {
        await Assert.ThrowsAsync<CliUsageException>(() => new ValidateEmailCommand().ExecuteAsync(
            new ValidateEmailSettings { Email = "user@example.com", DnsEndpoint = "999" }, CancellationToken.None));
    }
}
