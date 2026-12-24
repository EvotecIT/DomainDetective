using DomainDetective.Helpers;
using System;
using System.Diagnostics.CodeAnalysis;
using System.IO;
using System.Linq;
using System.Text;
using System.Text.Json;
using System.Threading.Tasks;
using DomainDetective.Definitions;
using DomainDetective.DesiredState;

namespace DomainDetective.CLI.Commands;

/// <summary>
/// Settings for <see cref="CertificateInventoryPolicyCommand"/>.
/// </summary>
internal sealed class CertificateInventoryPolicySettings {
    /// <summary>Certificate monitor cache directory (defaults to system temp path).</summary>
    public string? CacheDirectory { get; set; }

    /// <summary>Only include snapshots captured since this UTC timestamp.</summary>
    public DateTime? SinceUtc { get; set; }

    /// <summary>Baseline policy profile (Strict, Balanced, Legacy).</summary>
    public string BaselineProfile { get; set; } = "Balanced";

    /// <summary>Include endpoints with no policy violations.</summary>
    public bool IncludeCompliant { get; set; }

    /// <summary>Maximum endpoint rows returned.</summary>
    public int MaxEndpoints { get; set; } = 300;

    /// <summary>Output JSON instead of tables.</summary>
    public bool Json { get; set; }

    /// <summary>Optional CSV output path for endpoint policy rows.</summary>
    public string? CsvPath { get; set; }

    /// <summary>Optional NDJSON output path for endpoint policy rows (one JSON object per line).</summary>
    public string? NdjsonPath { get; set; }

    /// <summary>Optional JSON file path with policy override rules.</summary>
    public string? PolicyOverridesPath { get; set; }

    /// <summary>Optional desired state configuration path used to resolve certificate inventory policy settings.</summary>
    public string? DesiredStatePath { get; set; }

    /// <summary>Domain/subject used to resolve desired state overrides when --desired-state-path is used.</summary>
    public string? DesiredStateDomain { get; set; }

    /// <summary>Optional mail classification used when resolving desired state overrides.</summary>
    public MailDomainClassificationCategory? MailClassification { get; set; }
}

/// <summary>
/// Evaluates persisted certificate inventory snapshots against a baseline policy profile.
/// </summary>
internal sealed class CertificateInventoryPolicyCommand {
    [RequiresUnreferencedCode("Calls System.Text.Json.JsonSerializer.Serialize<TValue>(TValue, JsonSerializerOptions)")]
    [RequiresDynamicCode("Calls System.Text.Json.JsonSerializer.Serialize<TValue>(TValue, JsonSerializerOptions)")]
    public Task<int> ExecuteAsync(CertificateInventoryPolicySettings settings, CancellationToken cancellationToken) {
        if (settings == null) {
            throw new ArgumentNullException(nameof(settings));
        }

        if (settings.MaxEndpoints < 0) {
            CliOutput.Error("--max-endpoints must be 0 or greater.");
            return Task.FromResult(ExitCode.Usage);
        }

        var cacheDirectory = CertificateInventoryCommandHelpers.ResolveCacheDirectory(settings.CacheDirectory);
        CertificateInventoryPolicyOverrides? policyOverrides = null;
        string normalizedProfile;
        bool includeCompliant = settings.IncludeCompliant;
        int maxEndpoints = settings.MaxEndpoints;

        if (!string.IsNullOrWhiteSpace(settings.DesiredStatePath)) {
            if (string.IsNullOrWhiteSpace(settings.DesiredStateDomain)) {
                CliOutput.Error("--desired-state-domain is required when --desired-state-path is used.");
                return Task.FromResult(ExitCode.Usage);
            }

            DesiredStateConfiguration configuration;
            try {
                configuration = DesiredStateConfiguration.Load(settings.DesiredStatePath!);
            } catch (Exception ex) {
                CliOutput.Error($"Failed to load desired state: {ex.Message}");
                return Task.FromResult(1);
            }

            ResolvedDesiredStateCertificateInventoryPolicy resolved;
            try {
                resolved = DesiredStateCertificateInventoryPolicyResolver.Resolve(
                    settings.DesiredStateDomain!,
                    configuration,
                    settings.MailClassification,
                    settings.DesiredStatePath);
            } catch (Exception ex) {
                CliOutput.Error($"Failed to resolve desired state certificate inventory policy: {ex.Message}");
                return Task.FromResult(1);
            }

            if (!resolved.Enabled) {
                CliOutput.Warning("Certificate inventory desired state is disabled for the resolved profile.");
                return Task.FromResult(0);
            }

            normalizedProfile = resolved.BaselineProfile;
            includeCompliant = resolved.IncludeCompliant;
            maxEndpoints = resolved.MaxEndpoints;
            policyOverrides = resolved.PolicyOverrides;
        } else {
            if (!CertificateInventoryPolicyAnalyzer.TryResolveBaselineProfile(settings.BaselineProfile, out normalizedProfile)) {
                CliOutput.Error($"--baseline-profile must be one of: {CertificateInventoryPolicyAnalyzer.BaselineProfileAcceptedValues}.");
                return Task.FromResult(ExitCode.Usage);
            }

            if (!string.IsNullOrWhiteSpace(settings.PolicyOverridesPath)) {
                try {
                    policyOverrides = CertificateInventoryPolicyOverrides.Load(settings.PolicyOverridesPath!);
                } catch (Exception ex) {
                    CliOutput.Error($"Failed to load policy overrides: {ex.Message}");
                    return Task.FromResult(1);
                }
            }
        }

        var monitor = new CertificateMonitor {
            CacheDirectory = cacheDirectory,
            PersistInventorySnapshots = false
        };

        var policy = monitor.BuildInventoryPolicy(
            sinceUtc: CertificateInventoryCommandHelpers.ToUtc(settings.SinceUtc),
            baselineProfile: normalizedProfile,
            includeCompliant: includeCompliant,
            maxEndpoints: maxEndpoints,
            policyOverrides: policyOverrides);

        if (!string.IsNullOrWhiteSpace(settings.CsvPath)) {
            try {
                WriteCsv(policy, settings.CsvPath!);
                CliOutput.Note($"CSV written: {settings.CsvPath}");
            } catch (Exception ex) {
                CliOutput.Error($"Failed to write CSV: {ex.Message}");
                return Task.FromResult(1);
            }
        }

        if (!string.IsNullOrWhiteSpace(settings.NdjsonPath)) {
            try {
                WriteNdjson(policy, settings.NdjsonPath!);
                CliOutput.Note($"NDJSON written: {settings.NdjsonPath}");
            } catch (Exception ex) {
                CliOutput.Error($"Failed to write NDJSON: {ex.Message}");
                return Task.FromResult(1);
            }
        }

        if (settings.Json) {
            Console.WriteLine(JsonSerializer.Serialize(policy, JsonOptions.Default));
            return Task.FromResult(0);
        }

        if (policy.SnapshotCount == 0) {
            CliOutput.Warning($"No inventory snapshots found in: {cacheDirectory}");
            return Task.FromResult(0);
        }

        var summary = new KeyValueList();
        summary.Value("Baseline Profile", policy.BaselineProfile);
        summary.Value("Snapshots", policy.SnapshotCount.ToString());
        summary.Value("Endpoints (Total)", policy.EndpointCount.ToString());
        summary.Value("Violation Endpoints", policy.ViolationEndpointCount.ToString());
        summary.Value("Compliant Endpoints", policy.CompliantEndpointCount.ToString());
        summary.Value("Matched Endpoints", policy.MatchedEndpointCount.ToString());
        summary.Value("Returned Endpoints", policy.Endpoints.Count.ToString());
        summary.Value("Truncated Endpoints", policy.EndpointsTruncatedByMaxEndpoints.ToString());
        summary.Value("Total Violations", policy.TotalViolationCount.ToString());
        summary.Value("Critical Violations", policy.CriticalViolationCount.ToString());
        summary.Value("High Violations", policy.HighViolationCount.ToString());
        summary.Value("Medium Violations", policy.MediumViolationCount.ToString());
        summary.Value("Low Violations", policy.LowViolationCount.ToString());
        CliOutput.WriteSummary("Certificate policy", summary);

        if (policy.ViolationCodeCounts.Count > 0) {
            var codes = new Table();
            codes.Title = "Top Violation Codes";
            codes.Column("Code");
            codes.Column("Count");
            foreach (var code in policy.ViolationCodeCounts
                         .OrderByDescending(x => x.Value)
                         .ThenBy(x => x.Key, StringComparer.OrdinalIgnoreCase)
                         .Take(20)) {
                codes.PlainRow(code.Key, code.Value.ToString());
            }
            Terminal.Write(codes);
        }

        if (policy.Endpoints.Count == 0) {
            CliOutput.Warning("No endpoint policy rows to display.");
            return Task.FromResult(0);
        }

        if (policy.Truncated) {
            CliOutput.Warning($"Endpoint rows truncated by --max-endpoints: {policy.EndpointsTruncatedByMaxEndpoints}");
        }

        var rows = new Table();
        rows.Title = "Certificate Policy Posture";
        rows.Column("Host");
        rows.Column("Port");
        rows.Column("Service");
        rows.Column("Status");
        rows.Column("Policy Severity");
        rows.Column("Violations");
        rows.Column("Risk");
        rows.Column("Issuer");
        rows.Column("Codes");

        foreach (var endpoint in policy.Endpoints) {
            var status = endpoint.Compliant ? "Compliant" : "NonCompliant";
            var severity = endpoint.MaxViolationSeverity;
            var codes = endpoint.Violations.Count == 0
                ? "-"
                : string.Join(",", endpoint.Violations.Select(violation => violation.Code));
            var risk = $"{endpoint.RiskSeverity}/{endpoint.RiskScore}";

            rows.PlainRow(
                endpoint.Host,
                endpoint.Port.ToString(),
                endpoint.Service,
                status,
                severity,
                endpoint.ViolationCount.ToString(),
                risk,
                endpoint.Issuer,
                codes);
        }

        Terminal.Write(rows);
        return Task.FromResult(0);
    }

    private static void WriteCsv(CertificateInventoryPolicySummary policy, string path) {
        var fullPath = Path.GetFullPath(path);
        var directory = Path.GetDirectoryName(fullPath);
        if (!string.IsNullOrWhiteSpace(directory)) {
            Directory.CreateDirectory(directory);
        }

        var sb = new StringBuilder();
        sb.AppendLine("Host,Port,Service,Compliant,EffectiveBaselineProfile,ReusePolicyScope,EffectiveMaxReuseEndpointCount,ViolationCount,MaxViolationSeverity,RiskScore,RiskSeverity,Issuer,RootIssuer,NotBeforeUtc,NotAfterUtc,DaysUntilValid,DaysToExpire,AuthenticationProfile,CertificateReuseEndpointCount,CertificateReuseDistinctServiceCount,CertificateReuseDistinctPortCount,SuppressedViolationCodes,AppliedPolicyOverrideRules,ViolationCodes,ViolationSeverities,ViolationMessages,RiskReasons");

        foreach (var endpoint in policy.Endpoints) {
            var violationCodes = endpoint.Violations.Count == 0
                ? string.Empty
                : string.Join("|", endpoint.Violations.Select(violation => violation.Code));
            var violationSeverities = endpoint.Violations.Count == 0
                ? string.Empty
                : string.Join("|", endpoint.Violations.Select(violation => violation.Severity));
            var violationMessages = endpoint.Violations.Count == 0
                ? string.Empty
                : string.Join("|", endpoint.Violations.Select(violation => violation.Message));
            var riskReasons = endpoint.RiskReasons.Count == 0
                ? string.Empty
                : string.Join("|", endpoint.RiskReasons);
            var suppressedViolationCodes = endpoint.SuppressedViolationCodes.Count == 0
                ? string.Empty
                : string.Join("|", endpoint.SuppressedViolationCodes);
            var appliedOverrideRules = endpoint.AppliedPolicyOverrideRules.Count == 0
                ? string.Empty
                : string.Join("|", endpoint.AppliedPolicyOverrideRules);

            sb.Append(CertificateInventoryCommandHelpers.EscapeCsv(endpoint.Host));
            sb.Append(',');
            sb.Append(endpoint.Port);
            sb.Append(',');
            sb.Append(CertificateInventoryCommandHelpers.EscapeCsv(endpoint.Service));
            sb.Append(',');
            sb.Append(endpoint.Compliant ? "true" : "false");
            sb.Append(',');
            sb.Append(CertificateInventoryCommandHelpers.EscapeCsv(endpoint.EffectiveBaselineProfile));
            sb.Append(',');
            sb.Append(CertificateInventoryCommandHelpers.EscapeCsv(endpoint.ReusePolicyScope));
            sb.Append(',');
            sb.Append(endpoint.EffectiveMaxReuseEndpointCount);
            sb.Append(',');
            sb.Append(endpoint.ViolationCount);
            sb.Append(',');
            sb.Append(CertificateInventoryCommandHelpers.EscapeCsv(endpoint.MaxViolationSeverity));
            sb.Append(',');
            sb.Append(endpoint.RiskScore);
            sb.Append(',');
            sb.Append(CertificateInventoryCommandHelpers.EscapeCsv(endpoint.RiskSeverity));
            sb.Append(',');
            sb.Append(CertificateInventoryCommandHelpers.EscapeCsv(endpoint.Issuer));
            sb.Append(',');
            sb.Append(CertificateInventoryCommandHelpers.EscapeCsv(endpoint.RootIssuer));
            sb.Append(',');
            sb.Append(CertificateInventoryCommandHelpers.EscapeCsv(endpoint.NotBeforeUtc?.UtcDateTime.ToString("O") ?? string.Empty));
            sb.Append(',');
            sb.Append(CertificateInventoryCommandHelpers.EscapeCsv(endpoint.NotAfterUtc?.UtcDateTime.ToString("O") ?? string.Empty));
            sb.Append(',');
            sb.Append(CertificateInventoryCommandHelpers.EscapeCsv(endpoint.DaysUntilValid?.ToString() ?? string.Empty));
            sb.Append(',');
            sb.Append(CertificateInventoryCommandHelpers.EscapeCsv(endpoint.DaysToExpire?.ToString() ?? string.Empty));
            sb.Append(',');
            sb.Append(CertificateInventoryCommandHelpers.EscapeCsv(endpoint.AuthenticationProfile));
            sb.Append(',');
            sb.Append(endpoint.CertificateReuseEndpointCount);
            sb.Append(',');
            sb.Append(endpoint.CertificateReuseDistinctServiceCount);
            sb.Append(',');
            sb.Append(endpoint.CertificateReuseDistinctPortCount);
            sb.Append(',');
            sb.Append(CertificateInventoryCommandHelpers.EscapeCsv(suppressedViolationCodes));
            sb.Append(',');
            sb.Append(CertificateInventoryCommandHelpers.EscapeCsv(appliedOverrideRules));
            sb.Append(',');
            sb.Append(CertificateInventoryCommandHelpers.EscapeCsv(violationCodes));
            sb.Append(',');
            sb.Append(CertificateInventoryCommandHelpers.EscapeCsv(violationSeverities));
            sb.Append(',');
            sb.Append(CertificateInventoryCommandHelpers.EscapeCsv(violationMessages));
            sb.Append(',');
            sb.Append(CertificateInventoryCommandHelpers.EscapeCsv(riskReasons));
            sb.AppendLine();
        }

        CertificateInventoryCommandHelpers.WriteUtf8Text(fullPath, sb.ToString());
    }

    private static void WriteNdjson(CertificateInventoryPolicySummary policy, string path) {
        var fullPath = Path.GetFullPath(path);
        var directory = Path.GetDirectoryName(fullPath);
        if (!string.IsNullOrWhiteSpace(directory)) {
            Directory.CreateDirectory(directory);
        }

        var sb = new StringBuilder();
        foreach (var endpoint in policy.Endpoints) {
            sb.AppendLine(CertificateInventoryCommandHelpers.SerializeJsonLine(endpoint));
        }

        CertificateInventoryCommandHelpers.WriteUtf8Text(fullPath, sb.ToString());
    }
}

