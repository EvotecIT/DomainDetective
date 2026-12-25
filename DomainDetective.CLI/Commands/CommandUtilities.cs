using DomainDetective.Reports.Console;
using DomainDetective;
using DnsClientX;
using PortScanProfile = DomainDetective.PortScanProfileDefinition.PortScanProfile;
using System.Diagnostics.CodeAnalysis;
using System.IO;
using System.Linq;
using System.Security.Cryptography.X509Certificates;
using DomainDetective.Helpers;
using System.Text.Json;
using System.Threading;

namespace DomainDetective.CLI;

/// <summary>
/// Helper methods used by CLI commands.
/// </summary>
internal static partial class CommandUtilities {
    internal static readonly string[] CheckNames = Enum.GetNames<HealthCheckType>();
    internal static readonly string[] DomainCheckNames = Enum
        .GetValues<HealthCheckType>()
        .Where(DomainHealthCheck.SupportsDomainVerification)
        .Select(static check => check.ToString())
        .ToArray();
    internal static readonly string[] PortProfileNames = Enum.GetNames<PortScanProfile>();

    internal static HealthCheckType[] ParseDomainChecks(
        IEnumerable<string> rawChecks,
        out IReadOnlyList<string> invalidChecks,
        out IReadOnlyList<HealthCheckType> unsupportedChecks)
    {
        var selected = new List<HealthCheckType>();
        var invalid = new List<string>();

        foreach (var rawCheck in rawChecks ?? Array.Empty<string>())
        {
            if (string.IsNullOrWhiteSpace(rawCheck))
            {
                continue;
            }

            foreach (var token in rawCheck.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
            {
                if (Enum.TryParse<HealthCheckType>(token, true, out var type) && Enum.IsDefined(type))
                {
                    selected.Add(type);
                }
                else
                {
                    invalid.Add(token);
                }
            }
        }

        invalidChecks = invalid
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToArray();
        unsupportedChecks = selected
            .Where(type => !DomainHealthCheck.SupportsDomainVerification(type))
            .Distinct()
            .ToArray();

        return selected
            .Where(DomainHealthCheck.SupportsDomainVerification)
            .Distinct()
            .ToArray();
    }

    /// <summary>Reads <c>--dns-endpoints</c> values, repeated or separated by commas.</summary>
    /// <exception cref="CliUsageException">A value is not a known endpoint.</exception>
    internal static DnsEndpoint[]? ParseDnsEndpoints(string[]? raw) {
        var endpoints = new List<DnsEndpoint>();
        foreach (string token in (raw ?? Array.Empty<string>()).SelectMany(static part =>
            (part ?? string.Empty).Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))) {
            if (!Enum.TryParse(token, true, out DnsEndpoint endpoint) || !Enum.IsDefined(endpoint)) {
                throw new CliUsageException($"Unknown DNS endpoint '{token}'. Use: {string.Join(", ", Enum.GetNames<DnsEndpoint>())}.");
            }
            endpoints.Add(endpoint);
        }
        return endpoints.Count == 0 ? null : endpoints.Distinct().ToArray();
    }

    [RequiresDynamicCode("Calls System.Text.Json.JsonSerializer.Serialize<TValue>(TValue, JsonSerializerOptions)")]
    [RequiresUnreferencedCode("Calls System.Text.Json.JsonSerializer.Serialize<TValue>(TValue, JsonSerializerOptions)")]
    internal static void AnalyzeARC(FileInfo? file, string? header, bool json) {
        string? headerText = null;
        if (file != null) {
            if (!file.Exists) {
                throw new FileNotFoundException($"File not found: {file.FullName}", file.FullName);
            }
            headerText = File.ReadAllText(file.FullName);
        } else if (!string.IsNullOrWhiteSpace(header)) {
            headerText = header;
        }

        if (string.IsNullOrWhiteSpace(headerText)) {
            throw new CliUsageException("Give the message headers with --file or --header.");
        }

        var hc = new DomainHealthCheck();
        var result = hc.VerifyARCAsync(headerText).GetAwaiter().GetResult();

        if (json) {
            var jsonText = JsonSerializer.Serialize(result, JsonOptions.Default);
            Console.WriteLine(jsonText);
        } else {
            Terminal.Write(ResultConsoleView.Build(DomainDetective.Views.Converters.Convert(result))!);
        }
    }

    [RequiresUnreferencedCode("Calls System.Text.Json.JsonSerializer.Serialize<TValue>(TValue, JsonSerializerOptions)")]
    [RequiresDynamicCode("Calls System.Text.Json.JsonSerializer.Serialize<TValue>(TValue, JsonSerializerOptions)")]
    internal static void AnalyzeDnsTunneling(string domain, string filePath, bool json) {
        if (!File.Exists(filePath)) {
            throw new FileNotFoundException($"File not found: {filePath}", filePath);
        }
        var lines = File.ReadAllLines(filePath);
        var hc = new DomainHealthCheck { DnsTunnelingLogs = lines };
        hc.CheckDnsTunnelingAsync(domain).GetAwaiter().GetResult();
        var result = hc.DnsTunnelingAnalysis;
        if (json) {
            var jsonText = JsonSerializer.Serialize(result, JsonOptions.Default);
            Console.WriteLine(jsonText);
        } else {
            SecurityReportView.WriteCheck(DomainDetective.Views.Converters.Convert(result), domain);
        }
    }

    [RequiresUnreferencedCode("Calls System.Text.Json.JsonSerializer.Serialize<T>(T, JsonSerializerOptions)")]
    [RequiresDynamicCode("Calls System.Text.Json.JsonSerializer.Serialize<T>(T, JsonSerializerOptions)")]
    internal static void ImportDmarcForensic(string path, bool json) {
        var reports = DmarcForensicParser.ParseZip(path).ToList();
        if (json) {
            var jsonText = JsonSerializer.Serialize(reports, JsonOptions.Default);
            Console.WriteLine(jsonText);
        } else {
            foreach (var report in reports) {
                Terminal.Write(EvidenceConsoleView.Build(report));
            }
        }
    }

    internal static async Task<int> RunChecks(string[] domains, HealthCheckType[]? checks, bool checkHttp, bool checkWeb, bool checkTakeover, bool autodiscoverEndpoints, bool outputJson, bool summaryOnly, bool subdomainPolicy, bool unicodeOutput, int[]? danePorts, bool showProgress, bool skipRevocation, PortScanProfile[]? portScanProfiles, DnsEndpoint dnsEndpoint = DnsEndpoint.System, DnsEndpoint[]? dnsEndpoints = null, MultiResolverStrategy multiResolverStrategy = MultiResolverStrategy.FirstSuccess, int? multiResolverMaxParallelism = null, int? subdomainsMaxResolutionChecks = null, int? subdomainsResolutionConcurrency = null, int? subdomainsResolutionMinIntervalMs = null, bool details = false, bool browse = false, CancellationToken cancellationToken = default) {
            Action<string, LogEventArgs>? progress = null;
            var activePlan = (checks == null || checks.Length == 0 ? DomainHealthCheck.DefaultChecks : checks)
                .Concat(checkWeb ? new[] { HealthCheckType.WEBSITE } : Array.Empty<HealthCheckType>()).Distinct().ToArray();
            DomainHealthCheck CreateHealthCheck(string domain) {
                var logger = new InternalLogger();
                logger.OnProgressMessage += (_, e) => progress?.Invoke(domain, e);
	            var hc = CliDataSources.Prepare(new DomainHealthCheck(dnsEndpoint, logger) { Verbose = false, UseSubdomainPolicy = subdomainPolicy, UnicodeOutput = unicodeOutput, Progress = false });
                if (dnsEndpoints != null && dnsEndpoints.Length > 0)
                {
                    hc.DnsEndpoints.Clear();
                    hc.DnsEndpoints.AddRange(dnsEndpoints);
                    hc.MultiResolverStrategy = multiResolverStrategy;
                    hc.MultiResolverMaxParallelism = multiResolverMaxParallelism;
                }
                if (subdomainsMaxResolutionChecks.HasValue)
                {
                    hc.SubdomainsAnalysis.MaxResolutionChecks = Math.Max(0, subdomainsMaxResolutionChecks.Value);
                }
                if (subdomainsResolutionConcurrency.HasValue)
                {
                    hc.SubdomainsAnalysis.ResolutionConcurrency = Math.Max(1, subdomainsResolutionConcurrency.Value);
                }
                if (subdomainsResolutionMinIntervalMs.HasValue)
                {
                    hc.SubdomainsAnalysis.ResolutionMinInterval = TimeSpan.FromMilliseconds(Math.Max(0, subdomainsResolutionMinIntervalMs.Value));
                }
	            hc.CertificateAnalysis.SkipRevocation = skipRevocation;
	
                return hc;
            }
            Task<IReadOnlyList<DomainHealthCheckRun>> RunAsync() => RunDomainBatchAsync(domains, activePlan, danePorts, portScanProfiles,
                CreateHealthCheck, checkHttp, checkTakeover, cancellationToken);
            string title = domains.Length == 1 ? $"Checking {domains[0]}" : $"Checking {domains.Length} domains";
            var runs = !showProgress || outputJson
                ? await RunAsync()
                : await CliOutput.RunWithStatusAsync(title, status => {
                    progress = (domain, e) => {
                        if (e.ProgressActivity == "HealthCheck") {
                            string subject = domains.Length == 1 ? title : $"{title}: {domain}";
                            status.Update(Markup.Escape($"{subject}, {e.ProgressCurrentSteps} of {e.ProgressTotalSteps} checks done"));
                        }
                    };
                    return RunAsync();
                });
            try {
                return WriteBatchResults(runs, activePlan, checkHttp, checkWeb, checkTakeover, autodiscoverEndpoints, outputJson, summaryOnly, unicodeOutput, details, browse, cancellationToken);
            } finally {
                foreach (var run in runs) { run.HealthCheck?.Dispose(); }
            }
    }
}
