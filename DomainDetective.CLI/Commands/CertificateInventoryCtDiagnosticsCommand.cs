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
/// Settings for <see cref="CertificateInventoryCtDiagnosticsCommand"/>.
/// </summary>
internal sealed class CertificateInventoryCtDiagnosticsSettings {
    public string? CacheDirectory { get; set; }

    public DateTime? SinceUtc { get; set; }

    public DateTime? UntilUtc { get; set; }

    public bool LatestOnly { get; set; }

    public string[] States { get; set; } = Array.Empty<string>();

    public string? LogUrlContains { get; set; }

    public string? ScopeContains { get; set; }

    public bool CircuitOpenOnly { get; set; }

    public bool FailureOnly { get; set; }

    public long? LagBeforeMin { get; set; }

    public long? LagBeforeMax { get; set; }

    public long? LagAfterMin { get; set; }

    public long? LagAfterMax { get; set; }

    public int? MaxFailed { get; set; }

    public int? MaxCircuitOpen { get; set; }

    public long? MaxLagAfter { get; set; }

    public bool NoFailOnThresholdBreach { get; set; }

    public int MaxResults { get; set; } = 2000;

    public bool Json { get; set; }

    public string? CsvPath { get; set; }

    public string? NdjsonPath { get; set; }
}

/// <summary>
/// Queries persisted native CT ingestion diagnostics.
/// </summary>
internal sealed class CertificateInventoryCtDiagnosticsCommand {
    private static readonly HashSet<string> AllowedStates = new(StringComparer.OrdinalIgnoreCase) {
        "Succeeded",
        "Failed",
        "CircuitOpen",
        "Unknown"
    };

    [RequiresUnreferencedCode("Calls System.Text.Json.JsonSerializer.Serialize<TValue>(TValue, JsonSerializerOptions)")]
    [RequiresDynamicCode("Calls System.Text.Json.JsonSerializer.Serialize<TValue>(TValue, JsonSerializerOptions)")]
    public Task<int> ExecuteAsync(CertificateInventoryCtDiagnosticsSettings settings, CancellationToken cancellationToken) {
        if (settings == null) {
            throw new ArgumentNullException(nameof(settings));
        }

        if (settings.MaxResults < 0) {
            CliOutput.Error("--max-results must be 0 or greater.");
            return Task.FromResult(ExitCode.Usage);
        }
        if (settings.MaxFailed.HasValue && settings.MaxFailed.Value < 0) {
            CliOutput.Error("--max-failed must be 0 or greater.");
            return Task.FromResult(ExitCode.Usage);
        }
        if (settings.MaxCircuitOpen.HasValue && settings.MaxCircuitOpen.Value < 0) {
            CliOutput.Error("--max-circuit-open must be 0 or greater.");
            return Task.FromResult(ExitCode.Usage);
        }
        if (settings.MaxLagAfter.HasValue && settings.MaxLagAfter.Value < 0) {
            CliOutput.Error("--max-lag-after must be 0 or greater.");
            return Task.FromResult(ExitCode.Usage);
        }

        var sinceUtc = CertificateInventoryCommandHelpers.ToUtc(settings.SinceUtc);
        var untilUtc = CertificateInventoryCommandHelpers.ToUtc(settings.UntilUtc);
        if (sinceUtc.HasValue && untilUtc.HasValue && sinceUtc.Value > untilUtc.Value) {
            CliOutput.Error("--since-utc must be less than or equal to --until-utc.");
            return Task.FromResult(ExitCode.Usage);
        }
        if (settings.LagBeforeMin.HasValue && settings.LagBeforeMax.HasValue && settings.LagBeforeMin.Value > settings.LagBeforeMax.Value) {
            CliOutput.Error("--lag-before-min must be less than or equal to --lag-before-max.");
            return Task.FromResult(ExitCode.Usage);
        }
        if (settings.LagAfterMin.HasValue && settings.LagAfterMax.HasValue && settings.LagAfterMin.Value > settings.LagAfterMax.Value) {
            CliOutput.Error("--lag-after-min must be less than or equal to --lag-after-max.");
            return Task.FromResult(ExitCode.Usage);
        }

        var query = new CertificateInventoryNativeCtDiagnosticsQuery {
            SinceUtc = sinceUtc,
            UntilUtc = untilUtc,
            LatestSnapshotOnly = settings.LatestOnly,
            LogUrlContains = settings.LogUrlContains,
            ScopeContains = settings.ScopeContains,
            CircuitOpenOnly = settings.CircuitOpenOnly,
            FailureOnly = settings.FailureOnly,
            LagBeforeMin = settings.LagBeforeMin,
            LagBeforeMax = settings.LagBeforeMax,
            LagAfterMin = settings.LagAfterMin,
            LagAfterMax = settings.LagAfterMax,
            MaxResults = settings.MaxResults
        };

        if (settings.States != null && settings.States.Length > 0) {
            foreach (var state in settings.States) {
                if (string.IsNullOrWhiteSpace(state)) {
                    continue;
                }

                var normalized = state.Trim();
                if (!AllowedStates.Contains(normalized)) {
                    CliOutput.Error($"Unsupported state: {normalized}. Allowed: Succeeded, Failed, CircuitOpen, Unknown.");
                    return Task.FromResult(ExitCode.Usage);
                }

                query.States.Add(normalized);
            }
        }

        var monitor = new CertificateMonitor {
            CacheDirectory = CertificateInventoryCommandHelpers.ResolveCacheDirectory(settings.CacheDirectory),
            PersistInventorySnapshots = false
        };
        var result = monitor.QueryInventoryNativeCtDiagnostics(query);
        var thresholds = BuildAlertThresholds(settings);
        if (thresholds != null) {
            result.AlertEvaluation = CertificateInventoryNativeCtDiagnosticsAlerts.Evaluate(result, thresholds);
        }

        if (!string.IsNullOrWhiteSpace(settings.CsvPath)) {
            try {
                WriteCsv(result, settings.CsvPath!);
                CliOutput.Note($"CSV written: {settings.CsvPath}");
            } catch (Exception ex) {
                CliOutput.Error($"Failed to write CSV: {ex.Message}");
                return Task.FromResult(1);
            }
        }

        if (!string.IsNullOrWhiteSpace(settings.NdjsonPath)) {
            try {
                WriteNdjson(result, settings.NdjsonPath!);
                CliOutput.Note($"NDJSON written: {settings.NdjsonPath}");
            } catch (Exception ex) {
                CliOutput.Error($"Failed to write NDJSON: {ex.Message}");
                return Task.FromResult(1);
            }
        }

        if (settings.Json) {
            Console.WriteLine(JsonSerializer.Serialize(result, JsonOptions.Default));
            return Task.FromResult(ResolveExitCode(result, settings, false));
        }

        var summary = new KeyValueList();
        summary.Value("Loaded Snapshots", result.LoadedSnapshotCount.ToString());
        summary.Value("Scanned Snapshots", result.ScannedSnapshotCount.ToString());
        summary.Value("Scanned Diagnostics", result.ScannedDiagnosticCount.ToString());
        summary.Value("Matched Diagnostics", result.MatchedDiagnosticCount.ToString());
        summary.Value("Highest LagAfter", result.MatchedLagAfterMax.HasValue ? result.MatchedLagAfterMax.Value.ToString() : "-");
        summary.Value("Returned Rows", result.Entries.Count.ToString());
        summary.Value("Truncated", result.Truncated ? "Yes" : "No");
        CliOutput.WriteSummary("Native CT diagnostics", summary);

        var hasThresholds = result.AlertEvaluation != null &&
                            (result.AlertEvaluation.MaxFailedDiagnosticsThreshold.HasValue ||
                             result.AlertEvaluation.MaxCircuitOpenDiagnosticsThreshold.HasValue ||
                             result.AlertEvaluation.MaxLagAfterThreshold.HasValue);
        if (hasThresholds) {
            var alert = result.AlertEvaluation!;
            var alerts = new Table { Title = "Threshold Evaluation" };
            alerts.Column("Metric");
            alerts.Column("Observed");
            alerts.Column("Threshold");
            alerts.Column("Breached");
            alerts.PlainRow(
                "Failed diagnostics",
                alert.FailedDiagnostics.ToString(),
                alert.MaxFailedDiagnosticsThreshold.HasValue ? alert.MaxFailedDiagnosticsThreshold.Value.ToString() : "-",
                alert.FailedDiagnosticsThresholdBreached ? "Yes" : "No");
            alerts.PlainRow(
                "Circuit-open diagnostics",
                alert.CircuitOpenDiagnostics.ToString(),
                alert.MaxCircuitOpenDiagnosticsThreshold.HasValue ? alert.MaxCircuitOpenDiagnosticsThreshold.Value.ToString() : "-",
                alert.CircuitOpenDiagnosticsThresholdBreached ? "Yes" : "No");
            alerts.PlainRow(
                "Highest LagAfter",
                alert.HighestLagAfter.HasValue ? alert.HighestLagAfter.Value.ToString() : "-",
                alert.MaxLagAfterThreshold.HasValue ? alert.MaxLagAfterThreshold.Value.ToString() : "-",
                alert.LagAfterThresholdBreached ? "Yes" : "No");
            Terminal.Write(alerts);
        }

        if (result.Entries.Count == 0) {
            CliOutput.Warning("No native CT diagnostics matched filters.");
            return Task.FromResult(ResolveExitCode(result, settings, true));
        }

        var rows = new Table();
        rows.Title = "Native CT Diagnostic Rows";
        rows.Column("Captured (UTC)");
        rows.Column("State");
        rows.Column("Scope");
        rows.Column("Log");
        rows.Column("Lag Before");
        rows.Column("Lag After");
        rows.Column("Circuit Until (UTC)");
        rows.Column("Failure");

        foreach (var observed in result.Entries) {
            var entry = observed.Entry ?? new NativeCtLogDiagnosticEntry();
            rows.PlainRow(
                observed.CapturedAtUtc.UtcDateTime.ToString("yyyy-MM-dd HH:mm:ss"),
                string.IsNullOrWhiteSpace(entry.State) ? "-" : entry.State,
                string.IsNullOrWhiteSpace(entry.Scope) ? "-" : entry.Scope,
                string.IsNullOrWhiteSpace(entry.LogUrl) ? "-" : entry.LogUrl,
                entry.LagBefore.HasValue ? entry.LagBefore.Value.ToString() : "-",
                entry.LagAfter.HasValue ? entry.LagAfter.Value.ToString() : "-",
                entry.CircuitOpenUntilUtc.HasValue ? entry.CircuitOpenUntilUtc.Value.UtcDateTime.ToString("yyyy-MM-dd HH:mm:ss") : "-",
                string.IsNullOrWhiteSpace(entry.Failure) ? "-" : entry.Failure);
        }
        Terminal.Write(rows);

        return Task.FromResult(ResolveExitCode(result, settings, true));
    }

    private static CertificateInventoryNativeCtDiagnosticsAlertThresholds? BuildAlertThresholds(CertificateInventoryCtDiagnosticsSettings settings) {
        if (!settings.MaxFailed.HasValue &&
            !settings.MaxCircuitOpen.HasValue &&
            !settings.MaxLagAfter.HasValue) {
            return null;
        }

        return new CertificateInventoryNativeCtDiagnosticsAlertThresholds {
            MaxFailedDiagnostics = settings.MaxFailed,
            MaxCircuitOpenDiagnostics = settings.MaxCircuitOpen,
            MaxLagAfter = settings.MaxLagAfter
        };
    }

    private static int ResolveExitCode(
        CertificateInventoryNativeCtDiagnosticsResult result,
        CertificateInventoryCtDiagnosticsSettings settings,
        bool renderThresholdMessages) {
        var alert = result.AlertEvaluation;
        if (alert == null || !alert.HasBreach) {
            return 0;
        }

        if (renderThresholdMessages) {
            foreach (var message in alert.BreachMessages) {
                CliOutput.Error($"Threshold breached: {message}");
            }
        }

        if (settings.NoFailOnThresholdBreach) {
            return 0;
        }

        return 2;
    }

    private static void WriteCsv(CertificateInventoryNativeCtDiagnosticsResult result, string path) {
        var fullPath = Path.GetFullPath(path);
        var directory = Path.GetDirectoryName(fullPath);
        if (!string.IsNullOrWhiteSpace(directory)) {
            Directory.CreateDirectory(directory);
        }

        var sb = new StringBuilder();
        sb.AppendLine("CapturedAtUtc,State,Scope,LogUrl,SharedIngestion,TreeSize,LastProcessedIndex,LagBefore,LagAfter,CircuitOpenUntilUtc,Failure");
        foreach (var observed in result.Entries) {
            var entry = observed.Entry ?? new NativeCtLogDiagnosticEntry();
            sb.Append(CertificateInventoryCommandHelpers.EscapeCsv(observed.CapturedAtUtc.UtcDateTime.ToString("O")));
            sb.Append(',');
            sb.Append(CertificateInventoryCommandHelpers.EscapeCsv(entry.State));
            sb.Append(',');
            sb.Append(CertificateInventoryCommandHelpers.EscapeCsv(entry.Scope));
            sb.Append(',');
            sb.Append(CertificateInventoryCommandHelpers.EscapeCsv(entry.LogUrl));
            sb.Append(',');
            sb.Append(entry.SharedIngestion);
            sb.Append(',');
            sb.Append(entry.TreeSize.HasValue ? entry.TreeSize.Value.ToString() : string.Empty);
            sb.Append(',');
            sb.Append(entry.LastProcessedIndex.HasValue ? entry.LastProcessedIndex.Value.ToString() : string.Empty);
            sb.Append(',');
            sb.Append(entry.LagBefore.HasValue ? entry.LagBefore.Value.ToString() : string.Empty);
            sb.Append(',');
            sb.Append(entry.LagAfter.HasValue ? entry.LagAfter.Value.ToString() : string.Empty);
            sb.Append(',');
            sb.Append(CertificateInventoryCommandHelpers.EscapeCsv(entry.CircuitOpenUntilUtc?.UtcDateTime.ToString("O") ?? string.Empty));
            sb.Append(',');
            sb.Append(CertificateInventoryCommandHelpers.EscapeCsv(entry.Failure));
            sb.AppendLine();
        }

        File.WriteAllText(fullPath, sb.ToString(), Encoding.UTF8);
    }

    private static void WriteNdjson(CertificateInventoryNativeCtDiagnosticsResult result, string path) {
        var fullPath = Path.GetFullPath(path);
        var directory = Path.GetDirectoryName(fullPath);
        if (!string.IsNullOrWhiteSpace(directory)) {
            Directory.CreateDirectory(directory);
        }

        using var stream = new StreamWriter(fullPath, false, new UTF8Encoding(false));
        foreach (var observed in result.Entries) {
            stream.WriteLine(JsonSerializer.Serialize(observed, JsonOptions.Default));
        }
    }
}
