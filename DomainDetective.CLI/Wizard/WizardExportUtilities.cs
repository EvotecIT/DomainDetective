using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using DomainDetective;
using DomainDetective.CLI.Commands;
using DomainDetective.Reports;

namespace DomainDetective.CLI.Wizard;

internal static class WizardExportUtilities
{
    internal static string WriteJson(DomainHealthCheck healthCheck, string outputPath)
    {
        if (healthCheck == null)
        {
            throw new ArgumentNullException(nameof(healthCheck));
        }
        if (outputPath == null)
        {
            throw new ArgumentNullException(nameof(outputPath));
        }
        if (string.IsNullOrWhiteSpace(outputPath))
        {
            throw new ArgumentException("Output path cannot be empty or whitespace.", nameof(outputPath));
        }

        var json = healthCheck.ToJson();
        ReportPathHelper.EnsureParentDirectoryExists(outputPath);
        File.WriteAllText(outputPath, json);
        return outputPath;
    }

    /// <summary>Writes the same HTML report as the report command.</summary>
    internal static async Task<string> WriteHtmlAsync(DomainHealthCheck healthCheck, string domain, string? outputPath, CancellationToken cancellationToken = default)
    {
        if (healthCheck == null)
        {
            throw new ArgumentNullException(nameof(healthCheck));
        }
        if (domain == null)
        {
            throw new ArgumentNullException(nameof(domain));
        }
        if (string.IsNullOrWhiteSpace(domain))
        {
            throw new ArgumentException("Domain cannot be empty or whitespace.", nameof(domain));
        }

        var resolvedPath = ReportPathHelper.ResolveOutputPath(outputPath, null, domain, ReportFormat.Html);
        var errors = new List<string>();
        var items = HealthCheckReportItems.BuildItems(healthCheck, domain, null, includeDnsTrace: true, errors);
        foreach (string error in errors.Distinct(StringComparer.OrdinalIgnoreCase))
        {
            CliOutput.Warning($"Report evidence is incomplete: {error}");
        }
        var result = await GenerateReportCommand.ExportReportsAsync(new GenerateReportCommand.Settings
        {
            Domain = domain, Formats = new[] { "html" }, OutputPath = resolvedPath, OpenInBrowser = false
        }, items, cancellationToken).ConfigureAwait(false);
        return result.Reports[0].FilePath ?? resolvedPath;
    }
}
