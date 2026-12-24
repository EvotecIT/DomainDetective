using DomainDetective.Reports.Console;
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

        Terminal.Write(CertificateInventoryConsoleView.Build(drift, drift.Endpoints.Count));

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

