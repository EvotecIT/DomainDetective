using DomainDetective.Helpers;
using System;
using System.Collections.Generic;
using System.Diagnostics.CodeAnalysis;
using System.IO;
using System.Linq;
using System.Text;
using System.Text.Json;
using System.Threading.Tasks;

namespace DomainDetective.CLI.Commands;

/// <summary>
/// Settings for <see cref="CertificateInventoryPolicyDriftCommand"/>.
/// </summary>
internal sealed class CertificateInventoryPolicyDriftSettings {
    /// <summary>Certificate monitor cache directory (defaults to system temp path).</summary>
    public string? CacheDirectory { get; set; }

    /// <summary>Only include snapshots captured since this UTC timestamp.</summary>
    public DateTime? SinceUtc { get; set; }

    /// <summary>Optional previous snapshot UTC selector (latest snapshot at or before timestamp).</summary>
    public DateTime? PreviousUtc { get; set; }

    /// <summary>Optional zero-based selector for previous snapshot from latest to oldest (0 = latest).</summary>
    public int? PreviousIndex { get; set; }

    /// <summary>Optional current snapshot UTC selector (latest snapshot at or before timestamp).</summary>
    public DateTime? CurrentUtc { get; set; }

    /// <summary>Optional zero-based selector for current snapshot from latest to oldest (0 = latest).</summary>
    public int? CurrentIndex { get; set; }

    /// <summary>Baseline policy profile (Strict, Balanced, Legacy).</summary>
    public string BaselineProfile { get; set; } = "Balanced";

    /// <summary>Only return endpoint rows with detected policy drift.</summary>
    public bool ChangedOnly { get; set; }

    /// <summary>Maximum endpoint rows returned.</summary>
    public int MaxEndpoints { get; set; } = 300;

    /// <summary>Output JSON instead of tables.</summary>
    public bool Json { get; set; }

    /// <summary>Optional CSV output path for endpoint policy drift rows.</summary>
    public string? CsvPath { get; set; }

    /// <summary>Optional NDJSON output path for endpoint policy drift rows (one JSON object per line).</summary>
    public string? NdjsonPath { get; set; }

    /// <summary>Optional JSON file path with policy override rules.</summary>
    public string? PolicyOverridesPath { get; set; }
}

/// <summary>
/// Displays endpoint-level policy drift between two persisted inventory snapshots.
/// </summary>
internal sealed class CertificateInventoryPolicyDriftCommand {
    [RequiresUnreferencedCode("Calls System.Text.Json.JsonSerializer.Serialize<TValue>(TValue, JsonSerializerOptions)")]
    [RequiresDynamicCode("Calls System.Text.Json.JsonSerializer.Serialize<TValue>(TValue, JsonSerializerOptions)")]
    public Task<int> ExecuteAsync(CertificateInventoryPolicyDriftSettings settings, CancellationToken cancellationToken) {
        if (settings == null) {
            throw new ArgumentNullException(nameof(settings));
        }

        if (settings.MaxEndpoints < 0) {
            CliOutput.Error("--max-endpoints must be 0 or greater.");
            return Task.FromResult(ExitCode.Usage);
        }
        if (settings.PreviousIndex.HasValue && settings.PreviousIndex.Value < 0) {
            CliOutput.Error("--previous-index must be 0 or greater.");
            return Task.FromResult(ExitCode.Usage);
        }
        if (settings.CurrentIndex.HasValue && settings.CurrentIndex.Value < 0) {
            CliOutput.Error("--current-index must be 0 or greater.");
            return Task.FromResult(ExitCode.Usage);
        }
        if (settings.PreviousUtc.HasValue && settings.PreviousIndex.HasValue) {
            CliOutput.Error("Use either --previous-utc or --previous-index, not both.");
            return Task.FromResult(1);
        }
        if (settings.CurrentUtc.HasValue && settings.CurrentIndex.HasValue) {
            CliOutput.Error("Use either --current-utc or --current-index, not both.");
            return Task.FromResult(1);
        }

        if (!CertificateInventoryPolicyAnalyzer.TryResolveBaselineProfile(settings.BaselineProfile, out var normalizedProfile)) {
            CliOutput.Error($"--baseline-profile must be one of: {CertificateInventoryPolicyAnalyzer.BaselineProfileAcceptedValues}.");
            return Task.FromResult(ExitCode.Usage);
        }

        var cacheDirectory = CertificateInventoryCommandHelpers.ResolveCacheDirectory(settings.CacheDirectory);
        CertificateInventoryPolicyOverrides? policyOverrides = null;
        if (!string.IsNullOrWhiteSpace(settings.PolicyOverridesPath)) {
            try {
                policyOverrides = CertificateInventoryPolicyOverrides.Load(settings.PolicyOverridesPath!);
            } catch (Exception ex) {
                CliOutput.Error($"Failed to load policy overrides: {ex.Message}");
                return Task.FromResult(1);
            }
        }

        var monitor = new CertificateMonitor {
            CacheDirectory = cacheDirectory,
            PersistInventorySnapshots = false
        };
        var sinceUtc = CertificateInventoryCommandHelpers.ToUtc(settings.SinceUtc);
        var previousCapturedAtUtc = CertificateInventoryCommandHelpers.ToUtc(settings.PreviousUtc);
        var currentCapturedAtUtc = CertificateInventoryCommandHelpers.ToUtc(settings.CurrentUtc);
        if (settings.PreviousIndex.HasValue || settings.CurrentIndex.HasValue) {
            var snapshotIndex = monitor
                .LoadInventorySnapshots(sinceUtc)
                .OrderByDescending(snapshot => snapshot.CapturedAtUtc)
                .ToList();

            if (settings.PreviousIndex.HasValue) {
                if (!TryResolveSnapshotByIndex(snapshotIndex, settings.PreviousIndex.Value, out var selectedSnapshot)) {
                    CliOutput.Error($"--previous-index {settings.PreviousIndex.Value} is out of range. Available snapshots: {snapshotIndex.Count}");
                    return Task.FromResult(ExitCode.Usage);
                }
                previousCapturedAtUtc = selectedSnapshot.CapturedAtUtc;
            }

            if (settings.CurrentIndex.HasValue) {
                if (!TryResolveSnapshotByIndex(snapshotIndex, settings.CurrentIndex.Value, out var selectedSnapshot)) {
                    CliOutput.Error($"--current-index {settings.CurrentIndex.Value} is out of range. Available snapshots: {snapshotIndex.Count}");
                    return Task.FromResult(ExitCode.Usage);
                }
                currentCapturedAtUtc = selectedSnapshot.CapturedAtUtc;
            }
        }

        var drift = monitor.BuildInventoryPolicyDrift(
            sinceUtc: sinceUtc,
            baselineProfile: normalizedProfile,
            previousCapturedAtUtc: previousCapturedAtUtc,
            currentCapturedAtUtc: currentCapturedAtUtc,
            changedOnly: settings.ChangedOnly,
            maxEndpoints: settings.MaxEndpoints,
            policyOverrides: policyOverrides);

        if (!string.IsNullOrWhiteSpace(settings.CsvPath)) {
            try {
                WriteCsv(drift, settings.CsvPath!);
                CliOutput.Note($"CSV written: {settings.CsvPath}");
            } catch (Exception ex) {
                CliOutput.Error($"Failed to write CSV: {ex.Message}");
                return Task.FromResult(1);
            }
        }

        if (!string.IsNullOrWhiteSpace(settings.NdjsonPath)) {
            try {
                WriteNdjson(drift, settings.NdjsonPath!);
                CliOutput.Note($"NDJSON written: {settings.NdjsonPath}");
            } catch (Exception ex) {
                CliOutput.Error($"Failed to write NDJSON: {ex.Message}");
                return Task.FromResult(1);
            }
        }

        if (settings.Json) {
            Console.WriteLine(JsonSerializer.Serialize(drift, JsonOptions.Default));
            return Task.FromResult(0);
        }

        if (drift.SnapshotCount == 0) {
            CliOutput.Warning($"No inventory snapshots found in: {cacheDirectory}");
            return Task.FromResult(0);
        }

        var summary = new KeyValueList();
        summary.Value("Baseline Profile", drift.BaselineProfile);
        summary.Value("Snapshots", drift.SnapshotCount.ToString());
        summary.Value("Requested Previous Snapshot", drift.RequestedPreviousCapturedAtUtc?.UtcDateTime.ToString("yyyy-MM-dd HH:mm:ss") ?? "-");
        summary.Value("Requested Current Snapshot", drift.RequestedCurrentCapturedAtUtc?.UtcDateTime.ToString("yyyy-MM-dd HH:mm:ss") ?? "-");
        summary.Value("Previous Snapshot", drift.PreviousCapturedAtUtc?.UtcDateTime.ToString("yyyy-MM-dd HH:mm:ss") ?? "-");
        summary.Value("Current Snapshot", drift.CurrentCapturedAtUtc?.UtcDateTime.ToString("yyyy-MM-dd HH:mm:ss") ?? "-");
        summary.Value("Previous Endpoints", drift.PreviousEndpointCount.ToString());
        summary.Value("Current Endpoints", drift.CurrentEndpointCount.ToString());
        summary.Value("Union Endpoints", drift.EndpointCount.ToString());
        summary.Value("Previous Violation Endpoints", drift.PreviousViolationEndpointCount.ToString());
        summary.Value("Current Violation Endpoints", drift.CurrentViolationEndpointCount.ToString());
        summary.Value("Added Violation Endpoints", drift.AddedViolationEndpointCount.ToString());
        summary.Value("Resolved Violation Endpoints", drift.ResolvedViolationEndpointCount.ToString());
        summary.Value("Increased Violation Endpoints", drift.IncreasedViolationEndpointCount.ToString());
        summary.Value("Decreased Violation Endpoints", drift.DecreasedViolationEndpointCount.ToString());
        summary.Value("Unchanged Violation Endpoints", drift.UnchangedViolationEndpointCount.ToString());
        summary.Value("Endpoints with Any Policy Change", drift.EndpointsWithAnyPolicyChange.ToString());
        summary.Value("Endpoints Matching Filters", drift.EndpointsMatchingFilters.ToString());
        summary.Value("Excluded by ChangedOnly", drift.EndpointsExcludedByChangedOnly.ToString());
        summary.Value("Returned Endpoints", drift.Endpoints.Count.ToString());
        summary.Value("Truncated Endpoints", drift.EndpointsTruncatedByMaxEndpoints.ToString());
        CliOutput.WriteSummary("Certificate policy drift", summary);

        if (drift.Warnings.Count > 0) {
            foreach (var warning in drift.Warnings) {
                if (string.IsNullOrWhiteSpace(warning)) {
                    continue;
                }

                CliOutput.Warning($"Warning: {warning}");
            }
        }

        if (drift.NewViolationCodeCounts.Count > 0) {
            var addedCodes = new Table();
            addedCodes.Title = "New Violation Codes";
            addedCodes.Column("Code");
            addedCodes.Column("Count");
            foreach (var code in drift.NewViolationCodeCounts
                         .OrderByDescending(x => x.Value)
                         .ThenBy(x => x.Key, StringComparer.OrdinalIgnoreCase)
                         .Take(20)) {
                addedCodes.PlainRow(code.Key, code.Value.ToString());
            }
            Terminal.Write(addedCodes);
        }

        if (drift.ResolvedViolationCodeCounts.Count > 0) {
            var resolvedCodes = new Table();
            resolvedCodes.Title = "Resolved Violation Codes";
            resolvedCodes.Column("Code");
            resolvedCodes.Column("Count");
            foreach (var code in drift.ResolvedViolationCodeCounts
                         .OrderByDescending(x => x.Value)
                         .ThenBy(x => x.Key, StringComparer.OrdinalIgnoreCase)
                         .Take(20)) {
                resolvedCodes.PlainRow(code.Key, code.Value.ToString());
            }
            Terminal.Write(resolvedCodes);
        }

        if (drift.Endpoints.Count == 0) {
            CliOutput.Warning("No endpoint policy drift rows to display.");
            return Task.FromResult(0);
        }

        if (drift.Truncated) {
            CliOutput.Warning($"Endpoint rows truncated by --max-endpoints: {drift.EndpointsTruncatedByMaxEndpoints}");
        }

        var rows = new Table();
        rows.Title = "Certificate Policy Drift";
        rows.Column("Host");
        rows.Column("Port");
        rows.Column("Status");
        rows.Column("Prev Viol");
        rows.Column("Cur Viol");
        rows.Column("Prev Sev");
        rows.Column("Cur Sev");
        rows.Column("New Codes");
        rows.Column("Resolved Codes");
        rows.Column("Changes");
        foreach (var endpoint in drift.Endpoints) {
            rows.PlainRow(
                endpoint.Host,
                endpoint.Port.ToString(),
                endpoint.Status,
                endpoint.PreviousViolationCount.ToString(),
                endpoint.CurrentViolationCount.ToString(),
                endpoint.PreviousMaxViolationSeverity,
                endpoint.CurrentMaxViolationSeverity,
                (endpoint.NewViolationCodes.Count == 0 ? "-" : string.Join(",", endpoint.NewViolationCodes)),
                (endpoint.ResolvedViolationCodes.Count == 0 ? "-" : string.Join(",", endpoint.ResolvedViolationCodes)),
                (endpoint.ChangeKinds.Count == 0 ? "-" : string.Join(",", endpoint.ChangeKinds)));
        }
        Terminal.Write(rows);

        return Task.FromResult(0);
    }

    private static void WriteCsv(CertificateInventoryPolicyDriftSummary drift, string path) {
        var fullPath = Path.GetFullPath(path);
        var directory = Path.GetDirectoryName(fullPath);
        if (!string.IsNullOrWhiteSpace(directory)) {
            Directory.CreateDirectory(directory);
        }

        var sb = new StringBuilder();
        sb.AppendLine("Host,Port,Status,PreviousCompliant,CurrentCompliant,PreviousViolationCount,CurrentViolationCount,PreviousMaxViolationSeverity,CurrentMaxViolationSeverity,PreviousRiskScore,CurrentRiskScore,PreviousRiskSeverity,CurrentRiskSeverity,PreviousIssuer,CurrentIssuer,PreviousNotAfterUtc,CurrentNotAfterUtc,PreviousViolationCodes,CurrentViolationCodes,NewViolationCodes,ResolvedViolationCodes,ChangeKinds");

        foreach (var endpoint in drift.Endpoints) {
            sb.Append(CertificateInventoryCommandHelpers.EscapeCsv(endpoint.Host));
            sb.Append(',');
            sb.Append(endpoint.Port);
            sb.Append(',');
            sb.Append(CertificateInventoryCommandHelpers.EscapeCsv(endpoint.Status));
            sb.Append(',');
            sb.Append(CertificateInventoryCommandHelpers.EscapeCsv(endpoint.PreviousCompliant?.ToString().ToLowerInvariant() ?? string.Empty));
            sb.Append(',');
            sb.Append(CertificateInventoryCommandHelpers.EscapeCsv(endpoint.CurrentCompliant?.ToString().ToLowerInvariant() ?? string.Empty));
            sb.Append(',');
            sb.Append(endpoint.PreviousViolationCount);
            sb.Append(',');
            sb.Append(endpoint.CurrentViolationCount);
            sb.Append(',');
            sb.Append(CertificateInventoryCommandHelpers.EscapeCsv(endpoint.PreviousMaxViolationSeverity));
            sb.Append(',');
            sb.Append(CertificateInventoryCommandHelpers.EscapeCsv(endpoint.CurrentMaxViolationSeverity));
            sb.Append(',');
            sb.Append(endpoint.PreviousRiskScore);
            sb.Append(',');
            sb.Append(endpoint.CurrentRiskScore);
            sb.Append(',');
            sb.Append(CertificateInventoryCommandHelpers.EscapeCsv(endpoint.PreviousRiskSeverity));
            sb.Append(',');
            sb.Append(CertificateInventoryCommandHelpers.EscapeCsv(endpoint.CurrentRiskSeverity));
            sb.Append(',');
            sb.Append(CertificateInventoryCommandHelpers.EscapeCsv(endpoint.PreviousIssuer));
            sb.Append(',');
            sb.Append(CertificateInventoryCommandHelpers.EscapeCsv(endpoint.CurrentIssuer));
            sb.Append(',');
            sb.Append(CertificateInventoryCommandHelpers.EscapeCsv(endpoint.PreviousNotAfterUtc?.UtcDateTime.ToString("O") ?? string.Empty));
            sb.Append(',');
            sb.Append(CertificateInventoryCommandHelpers.EscapeCsv(endpoint.CurrentNotAfterUtc?.UtcDateTime.ToString("O") ?? string.Empty));
            sb.Append(',');
            sb.Append(CertificateInventoryCommandHelpers.EscapeCsv(string.Join("|", endpoint.PreviousViolationCodes)));
            sb.Append(',');
            sb.Append(CertificateInventoryCommandHelpers.EscapeCsv(string.Join("|", endpoint.CurrentViolationCodes)));
            sb.Append(',');
            sb.Append(CertificateInventoryCommandHelpers.EscapeCsv(string.Join("|", endpoint.NewViolationCodes)));
            sb.Append(',');
            sb.Append(CertificateInventoryCommandHelpers.EscapeCsv(string.Join("|", endpoint.ResolvedViolationCodes)));
            sb.Append(',');
            sb.Append(CertificateInventoryCommandHelpers.EscapeCsv(string.Join("|", endpoint.ChangeKinds)));
            sb.AppendLine();
        }

        CertificateInventoryCommandHelpers.WriteUtf8Text(fullPath, sb.ToString());
    }

    private static void WriteNdjson(CertificateInventoryPolicyDriftSummary drift, string path) {
        var fullPath = Path.GetFullPath(path);
        var directory = Path.GetDirectoryName(fullPath);
        if (!string.IsNullOrWhiteSpace(directory)) {
            Directory.CreateDirectory(directory);
        }

        var sb = new StringBuilder();
        foreach (var endpoint in drift.Endpoints) {
            sb.AppendLine(CertificateInventoryCommandHelpers.SerializeJsonLine(endpoint));
        }

        CertificateInventoryCommandHelpers.WriteUtf8Text(fullPath, sb.ToString());
    }

    private static bool TryResolveSnapshotByIndex(
        IReadOnlyList<CertificateInventorySnapshot> snapshots,
        int index,
        out CertificateInventorySnapshot selectedSnapshot) {
        selectedSnapshot = null!;
        if (index < 0 || index >= snapshots.Count) {
            return false;
        }

        selectedSnapshot = snapshots[index];
        return true;
    }
}

