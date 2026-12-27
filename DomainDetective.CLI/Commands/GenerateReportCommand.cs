using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading.Tasks;
using DomainDetective.Reports;
using DomainDetective.Reports.Artifacts;
using DomainDetective.TimeSeries.DmarcAggregate;
using DomainDetective.TimeSeries.Registration;
using DomainDetective.TimeSeries.TlsRpt;
using DnsClientX;

namespace DomainDetective.CLI.Commands;

/// <summary>
/// CLI command for generating domain security reports
/// </summary>
internal sealed class GenerateReportCommand {
    public sealed class Settings {
        public string Domain { get; set; } = string.Empty;
        
        public string[] Formats { get; set; } = Array.Empty<string>();
        
        public string? OutputPath { get; set; }
        
        /// <summary>Where to keep the assessment as JSON, for <c>compare</c>.</summary>
        public string? ResultPath { get; set; }

        public string Template { get; set; } = "default";
        
        public string Theme { get; set; } = "system";
        
        /// <summary>Open the reports once written; by default only when someone is at the terminal.</summary>
        public bool? OpenInBrowser { get; set; }
        
        public bool IncludeTechnical { get; set; } = true;
        
        public bool IncludeRecommendations { get; set; } = true;

        public string? StorePath { get; set; }

        public bool IncludeDnsTrace { get; set; }

        public bool IncludeDnsPropagation { get; set; }

        public DnsEndpoint DnsEndpoint { get; set; } = DnsEndpoint.System;

        public string[] DnsEndpoints { get; set; } = Array.Empty<string>();

        public MultiResolverStrategy MultiResolverStrategy { get; set; } = MultiResolverStrategy.FirstSuccess;

        public int? MultiResolverMaxParallelism { get; set; }
    }
    
    public async Task<int> ExecuteAsync(Settings settings, CancellationToken cancellationToken) {
        DnsEndpoint[]? dnsEndpoints;
        try {
            ValidatePresentation(settings);
            dnsEndpoints = CommandUtilities.ParseDnsEndpoints(settings.DnsEndpoints);
        } catch (Exception ex) when (ex is InvalidOperationException or ArgumentException) {
            throw new CliUsageException(ex.Message);
        }

        var conversionErrors = new List<string>();
        var (exports, runDir) = await CliOutput.RunWithStatusAsync($"Checking {settings.Domain}", async status => {
            var logger = new InternalLogger(false);
            using var healthCheck = new DomainHealthCheck(settings.DnsEndpoint, logger);
            if (dnsEndpoints != null) {
                healthCheck.DnsEndpoints.Clear();
                healthCheck.DnsEndpoints.AddRange(dnsEndpoints);
                healthCheck.MultiResolverStrategy = settings.MultiResolverStrategy;
                healthCheck.MultiResolverMaxParallelism = settings.MultiResolverMaxParallelism;
            }
            var artifactsBase = DomainDetective.Reports.FilePathHelper.ResolveBaseDirectory(settings.OutputPath, null);
            using var coord = RunCoordinator.Begin(settings.Domain, logger, artifactsBase);

            // Report-oriented default check set (broader than DomainHealthCheck.Verify defaults).
            var reportChecks = new List<HealthCheckType> {
                HealthCheckType.MX,
                HealthCheckType.SPF,
                HealthCheckType.DKIM,
                HealthCheckType.DMARC,
                HealthCheckType.TYPOSQUATTING,
                HealthCheckType.CAA,
                HealthCheckType.DNSBL,
                HealthCheckType.RPKI,
                HealthCheckType.NS,
                HealthCheckType.SOA,
                HealthCheckType.TTL,
                HealthCheckType.ZONETRANSFER,
                HealthCheckType.WILDCARDDNS,
                HealthCheckType.MTASTS,
                HealthCheckType.TLSRPT,
                HealthCheckType.DANE,
                HealthCheckType.DNSSEC,
                HealthCheckType.HTTP,
                HealthCheckType.CERT,
                HealthCheckType.CTTIMELINE,
                HealthCheckType.SUBDOMAINS,
                HealthCheckType.DNSINVENTORY,
                HealthCheckType.DNSAMPLIFICATION,
                HealthCheckType.DNSOVERTLS,
                HealthCheckType.IPENRICHMENT,
                // Registration and reputation evidence for the risk profile.
                HealthCheckType.RDAP,
                HealthCheckType.THREATINTEL,
                HealthCheckType.FCRDNS,
            };
            if (settings.IncludeDnsTrace) {
                reportChecks.Add(HealthCheckType.DNSTRACE);
            }
            if (settings.IncludeDnsPropagation) {
                reportChecks.Add(HealthCheckType.DNSPROPAGATION);
            }
            try {
                await healthCheck.Verify(settings.Domain, reportChecks.ToArray(), cancellationToken: cancellationToken);
            } catch (DnsQueryFailureException ex) {
                // The report keeps the completed checks and lists the failed ones.
                CliOutput.Warning($"Scan incomplete: {ex.Message}");
            }

            cancellationToken.ThrowIfCancellationRequested();
            status.Update("Writing the report");
            // Capture the run artifacts once, then send all report formats through one export batch.
            var directory = coord.End(healthCheck);
            var items = HealthCheckReportItems.BuildItems(healthCheck, settings.Domain, settings.StorePath, settings.IncludeDnsTrace, conversionErrors);
            return (await ExportReportsAsync(settings, items, cancellationToken, healthCheck), directory);
        });

        string[] skipped = conversionErrors.Distinct(StringComparer.OrdinalIgnoreCase).ToArray();
        if (skipped.Length > 0) {
            CliOutput.Warning($"Some report sections could not be converted and were skipped: {string.Join("; ", skipped.Take(25))}"
                + (skipped.Length > 25 ? $"; and {skipped.Length - 25} more" : string.Empty));
        }
        var written = new KeyValueList().Value("Domain", settings.Domain);
        foreach (ReportResult report in exports.Reports) {
            written.Value(report.Format.ToString(), report.FilePath);
        }
        if (!string.IsNullOrWhiteSpace(settings.ResultPath)) {
            written.Value("Result", Path.GetFullPath(settings.ResultPath));
        }
        written.Value("Artifacts", runDir);
        CliOutput.WriteSummary("Report", written);
        return ExitCode.Success;
    }

    /// <summary>Validates CLI presentation options before progress, analysis or report writes begin.</summary>
    internal static IReadOnlyList<ReportFormat> ValidatePresentation(Settings settings) {
        if (settings == null) { throw new ArgumentNullException(nameof(settings)); }
        var requested = ReportFormatParser.Parse(settings.Formats);
        IReadOnlyList<ReportFormat> formats = requested.Count > 0 ? requested : new[] { ReportFormat.Html };
        if (!string.Equals(settings.Template?.Trim(), "default", StringComparison.OrdinalIgnoreCase)) {
            throw new InvalidOperationException("Assessment reports support only --template default. Remove the template override.");
        }
        if (!settings.IncludeTechnical) {
            throw new InvalidOperationException("Assessment reports include technical details; --technical=false is not supported.");
        }
        if (!settings.IncludeRecommendations) {
            throw new InvalidOperationException("Assessment reports include recommendations; --recommendations=false is not supported.");
        }
        string theme = (settings.Theme ?? string.Empty).Trim().ToLowerInvariant();
        if (formats.Contains(ReportFormat.Html)) {
            if (theme != "system" && theme != "light" && theme != "dark") {
                throw new InvalidOperationException("HTML reports support --theme system, light or dark.");
            }
        } else if (theme != "system") {
            throw new InvalidOperationException("--theme light and --theme dark apply only to HTML reports. Use --theme system for other formats.");
        }
        if (!string.IsNullOrWhiteSpace(settings.OutputPath)) {
            EnsureSeparateResult(settings, formats.Select(format => (format, (string?)ReportPathHelper.ResolveOutputPathForFormat(settings.OutputPath, null, settings.Domain, format, formats))));
        }
        return formats;
    }

    private static void EnsureSeparateResult(Settings settings, IEnumerable<(ReportFormat Format, string? Path)> reports) {
        if (string.IsNullOrWhiteSpace(settings.ResultPath)) { return; }
        string result = Path.GetFullPath(settings.ResultPath);
        // A Markdown page also writes its source next to it.
        IEnumerable<string?> paths = reports.SelectMany(static report => report.Format == ReportFormat.MarkdownHtml
            ? new[] { report.Path, Path.ChangeExtension(report.Path, ".md") } : new[] { report.Path });
        if (paths.Any(path => !string.IsNullOrWhiteSpace(path) && string.Equals(Path.GetFullPath(path), result, StringComparison.OrdinalIgnoreCase))) {
            throw new InvalidOperationException($"--save-result would overwrite the report {result}. Use another file name.");
        }
    }

    /// <summary>Exports already-collected views through the same production path used after a CLI scan.</summary>
    internal static async Task<CompositionExportResult> ExportReportsAsync(Settings settings, IReadOnlyList<object> items,
        CancellationToken cancellationToken = default, DomainHealthCheck? healthCheck = null) {
        var formats = ValidatePresentation(settings);
        bool includeJson = formats.Contains(ReportFormat.Json);
        if (includeJson && healthCheck == null) {
            throw new ArgumentNullException(nameof(healthCheck), "The JSON report requires the collected health-check results.");
        }
        // The result comes first: a report that cannot be written must not cost the collected results.
        if (items.Count > 0) { await SaveResultAsync(settings, items, cancellationToken).ConfigureAwait(false); }
        var assessmentFormats = formats.Where(format => format != ReportFormat.Json).ToArray();
        string? assessmentPath = includeJson && assessmentFormats.Length == 1 && assessmentFormats[0] == ReportFormat.MarkdownHtml
            ? ReportPathHelper.ResolveOutputPathForFormat(settings.OutputPath, null, settings.Domain, ReportFormat.MarkdownHtml, formats)
            : settings.OutputPath;
        var result = assessmentFormats.Length == 0 ? new CompositionExportResult {
            Items = items, Subjects = new[] { settings.Domain }, SubjectLabel = settings.Domain
        } : await CompositionExportService.ExportAsync(new CompositionExportRequest {
            Items = items, Formats = assessmentFormats, ExportPath = assessmentPath,
            Title = $"Security Report - {settings.Domain}", HtmlTheme = settings.Theme.Trim().ToLowerInvariant(),
            AutoCollectTtl = false, OpenInBrowser = settings.OpenInBrowser ?? (CliOutput.IsInteractive && string.IsNullOrEmpty(Environment.GetEnvironmentVariable("CI")))
        }, null, cancellationToken).ConfigureAwait(false);
        if (includeJson) {
            cancellationToken.ThrowIfCancellationRequested();
            // Keep the existing raw-analysis JSON contract; assessment JSON belongs to the composition API.
            string path = ReportPathHelper.ResolveOutputPathForFormat(settings.OutputPath, null,
                settings.Domain, ReportFormat.Json, formats);
            var json = await new ReportDispatcher().GenerateAsync(healthCheck!, new ReportOptions {
                Format = ReportFormat.Json, OutputPath = path
            }, settings.Domain).ConfigureAwait(false);
            result.Reports = result.Reports.Concat(new[] { json }).OrderBy(report => formats.ToList().IndexOf(report.Format)).ToArray();
        }
        if (result.Reports.Count == 0) { throw new InvalidOperationException("No completed report inputs are available to export."); }
        foreach (var report in result.Reports) { EnsureReportSucceeded(report); }
        EnsureSeparateResult(settings, result.Reports.Select(static report => (report.Format, (string?)report.FilePath)));
        return result;
    }

    private static async Task SaveResultAsync(Settings settings, IReadOnlyList<object> items, CancellationToken cancellationToken) {
        if (string.IsNullOrWhiteSpace(settings.ResultPath)) { return; }
        string path = Path.GetFullPath(settings.ResultPath);
        Directory.CreateDirectory(Path.GetDirectoryName(path)!);
        // An earlier result stays as it is until the new one is written completely.
        string partial = $"{path}.{Guid.NewGuid():N}.tmp";
        try {
            await File.WriteAllTextAsync(partial, DomainAssessmentJson.Serialize(DomainAssessmentBuilder.Build(items)), cancellationToken).ConfigureAwait(false);
            File.Move(partial, path, overwrite: true);
        } finally {
            File.Delete(partial);
        }
    }

    internal static void EnsureReportSucceeded(ReportResult result)
    {
        if (result == null)
        {
            throw new ArgumentNullException(nameof(result));
        }

        if (!result.Success)
        {
            throw new InvalidOperationException(string.IsNullOrWhiteSpace(result.ErrorMessage)
                ? "Report generation failed."
                : result.ErrorMessage);
        }
    }

}
