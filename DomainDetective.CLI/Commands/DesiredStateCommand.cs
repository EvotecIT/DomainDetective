using DomainDetective.Reports.Console;
using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text.Json;
using System.Threading.Tasks;
using DnsClientX;
using DomainDetective.DesiredState;
using DomainDetective.Helpers;
using DomainDetective.Reports;

namespace DomainDetective.CLI.Commands;

/// <summary>
/// Evaluates a domain against a Desired State baseline.
/// </summary>
internal sealed class DesiredStateCommand {
    public sealed class Settings {
        public string[] Domains { get; set; } = Array.Empty<string>();

        public string? DesiredStatePath { get; set; }

        public string? Mode { get; set; }

        public bool NoClassification { get; set; }

        public bool FailFast { get; set; }

        public bool LogEvaluationErrorsAsErrors { get; set; }

        public bool Json { get; set; }

        public bool Unicode { get; set; }

        public string[] Formats { get; set; } = Array.Empty<string>();

        public string? OutputPath { get; set; }

        public bool OpenInBrowser { get; set; }

        public DnsEndpoint DnsEndpoint { get; set; } = DnsEndpoint.System;

        public string[] DnsEndpoints { get; set; } = Array.Empty<string>();

        public MultiResolverStrategy MultiResolverStrategy { get; set; } = MultiResolverStrategy.FirstSuccess;

        public int? MultiResolverMaxParallelism { get; set; }
    }

    public async Task<int> ExecuteAsync(Settings settings, CancellationToken cancellationToken) {
        IReadOnlyList<ReportFormat> exportFormats;
        try {
            exportFormats = ReportFormatParser.Parse(settings.Formats);
        } catch (ArgumentException ex) {
            throw new CliUsageException(ex.Message);
        }
        var config = LoadConfiguration(settings.DesiredStatePath);
        var mode = ResolveMode(settings.Mode, config.Mode);
        DnsEndpoint[]? dnsEndpoints = CommandUtilities.ParseDnsEndpoints(settings.DnsEndpoints);
        var wantsClassification = !settings.NoClassification && config.RequiresMailClassification();

        var domains = settings.Domains.Length > 0
            ? settings.Domains.Select(CliHelpers.ToAscii).ToArray()
            : Array.Empty<string>();

        if (domains.Length == 0) {
            CliOutput.Error("No domains specified.");
            return ExitCode.Usage;
        }

        var exportRequested = exportFormats.Count > 0 || !string.IsNullOrWhiteSpace(settings.OutputPath);

        var views = new List<DomainDetective.Views.DesiredStateInfo>();
        var successfulDomains = 0;
        var failedDomains = 0;

        foreach (var domain in domains) {
            try {
                var logger = new InternalLogger(false);
                var healthCheck = CliDataSources.Prepare(new DomainHealthCheck(settings.DnsEndpoint, logger));

                if (dnsEndpoints != null && dnsEndpoints.Length > 0) {
                    healthCheck.DnsEndpoints.Clear();
                    healthCheck.DnsEndpoints.AddRange(dnsEndpoints);
                    healthCheck.MultiResolverStrategy = settings.MultiResolverStrategy;
                    healthCheck.MultiResolverMaxParallelism = settings.MultiResolverMaxParallelism;
                }

                DomainDetective.Definitions.MailDomainClassificationCategory? classification = null;
                if (wantsClassification) {
                    var classifier = new MailDomainClassifier(healthCheck, logger);
                    var mc = await classifier.ClassifyAsync(domain, cancellationToken);
                    classification = mc.Classification;
                }

                var profile = config.ResolveProfile(domain, classification);
                var toRun = config.GetChecksToRun(profile, mode);

                string[]? dkimSelectors = null;
                if (profile.Dkim != null && profile.Dkim.Enabled != false && profile.Dkim.RequiredSelectors != null && profile.Dkim.RequiredSelectors.Length > 0) {
                    dkimSelectors = profile.Dkim.RequiredSelectors;
                    healthCheck.ExecutionOptions.IncludeMissingDkimSelectors = true;
                }

                ServiceType[]? daneServiceTypes = null;
                if (profile.Dane != null && profile.Dane.Enabled != false && profile.Dane.RequiredServices != null && profile.Dane.RequiredServices.Length > 0) {
                    daneServiceTypes = profile.Dane.RequiredServices;
                }

                if (profile.Bimi != null && profile.Bimi.Enabled != false && profile.Bimi.SkipIndicatorDownload == true) {
                    healthCheck.ExecutionOptions.SkipBimiIndicatorDownload = true;
                }

                try {
                    await healthCheck.Verify(
                        domain,
                        healthCheckTypes: toRun,
                        dkimSelectors: dkimSelectors,
                        daneServiceType: daneServiceTypes,
                        cancellationToken: cancellationToken,
                        useDefaultChecksWhenEmpty: false);
                } catch (DnsQueryFailureException ex) {
                    // The evaluation reports each check that could not be verified.
                    CliOutput.Warning($"Scan incomplete for {domain}: {ex.Message}");
                }

                var desired = DesiredStateEvaluator.Evaluate(domain, healthCheck, profile, classification, new DesiredStateEvaluationOptions {
                    ThrowOnError = settings.FailFast,
                    LogExceptionsAsErrors = settings.LogEvaluationErrorsAsErrors
                });
                desired.Mode = mode;
                var view = DomainDetective.Views.Converters.Convert(desired, profile, mode);
                views.Add(view);
                successfulDomains++;

                if (!exportRequested && !settings.Json) {
                    if (settings.Unicode && view.Subject != null) {
                        view.Subject = CliHelpers.ToUnicode(view.Subject);
                    }
                    Terminal.Write(DesiredStateConsoleView.Build(view));
                }
            } catch (OperationCanceledException) {
                throw;
            } catch (Exception ex) {
                failedDomains++;
                CliOutput.Error($"Desired state evaluation failed for {domain}: {ex.Message}");
            }
        }

        if (successfulDomains == 0) {
            if (failedDomains > 0) {
                CliOutput.Error("Desired state evaluation failed for all requested domains.");
            }
            return 1;
        }

        if (settings.Json) {
            // The shape follows what was asked for, so a failed domain does not turn a list into a single object.
            object payload = domains.Length == 1 ? views[0] : views;
            Console.WriteLine(JsonSerializer.Serialize(payload, JsonOptions.Default));
        }

        if (exportRequested && views.Count > 0) {
            var result = await ExportReportsAsync(settings, views, cancellationToken).ConfigureAwait(false);
            var failed = result.Reports.Where(r => !r.Success).ToList();
            if (failed.Count > 0) {
                foreach (var r in failed) {
                    CliOutput.Warning($"Export failed for {r.Format}: {r.ErrorMessage}");
                }
                return 1;
            }
        }

        return failedDomains == 0 ? ExitCode.Success : ExitCode.Failure;
    }

    private static DesiredStateConfiguration LoadConfiguration(string? path) {
        if (string.IsNullOrWhiteSpace(path)) {
            return new DesiredStateConfiguration();
        }

        var full = Path.GetFullPath(path);
        return DesiredStateConfiguration.Load(full);
    }

    private static DesiredStateMode ResolveMode(string? mode, DesiredStateMode fallback) {
        if (string.IsNullOrWhiteSpace(mode)) {
            return fallback;
        }

        if (Enum.TryParse(mode, true, out DesiredStateMode parsed)) {
            return parsed;
        }

        throw new CliUsageException($"Invalid desired state mode '{mode}'. Expected BaselineOnly, HybridSplit, or BestPracticesForUnspecified.");
    }

    /// <summary>Exports evaluated desired-state views in one report batch without repeating evaluation.</summary>
    internal static Task<CompositionExportResult> ExportReportsAsync(Settings settings, IReadOnlyList<object> items,
        CancellationToken cancellationToken = default) {
        var formats = ReportFormatParser.Parse(settings.Formats);
        return CompositionExportService.ExportAsync(new CompositionExportRequest {
            Items = items, Formats = formats.Count > 0 ? formats : new[] { ReportFormat.Html },
            ExportPath = settings.OutputPath, OpenInBrowser = settings.OpenInBrowser, AutoCollectTtl = false
        }, null, cancellationToken);
    }
}
