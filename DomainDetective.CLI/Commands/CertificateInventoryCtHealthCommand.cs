using DomainDetective.Helpers;
using System;
using System.Diagnostics.CodeAnalysis;
using System.IO;
using System.Linq;
using System.Text;
using System.Text.Json;
using System.Threading.Tasks;

namespace DomainDetective.CLI.Commands;

/// <summary>
/// Settings for <see cref="CertificateInventoryCtHealthCommand"/>.
/// </summary>
internal sealed class CertificateInventoryCtHealthSettings {
    public string? CacheDirectory { get; set; }

    public DateTime? SinceUtc { get; set; }

    public DateTime? UntilUtc { get; set; }

    public bool LatestOnly { get; set; }

    public int MaxSnapshots { get; set; } = 60;

    public int? MaxFailed { get; set; }

    public int? MaxCircuitOpen { get; set; }

    public long? MaxLagAfter { get; set; }

    public bool FailOnAnyBreach { get; set; }

    public bool NoFailOnThresholdBreach { get; set; }

    public bool Json { get; set; }

    public string? CsvPath { get; set; }

    public string? NdjsonPath { get; set; }
}

/// <summary>
/// Shows CT ingestion health timeline and latest breach status from persisted inventory snapshots.
/// </summary>
internal sealed class CertificateInventoryCtHealthCommand {
    [RequiresUnreferencedCode("Calls System.Text.Json.JsonSerializer.Serialize<TValue>(TValue, JsonSerializerOptions)")]
    [RequiresDynamicCode("Calls System.Text.Json.JsonSerializer.Serialize<TValue>(TValue, JsonSerializerOptions)")]
    public Task<int> ExecuteAsync(CertificateInventoryCtHealthSettings settings, CancellationToken cancellationToken) {
        if (settings == null) {
            throw new ArgumentNullException(nameof(settings));
        }

        if (settings.MaxSnapshots < 0) {
            CliOutput.Error("--max-snapshots must be 0 or greater.");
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

        var monitor = new CertificateMonitor {
            CacheDirectory = CertificateInventoryCommandHelpers.ResolveCacheDirectory(settings.CacheDirectory),
            PersistInventorySnapshots = false
        };
        var query = new CertificateInventoryNativeCtDiagnosticsHealthQuery {
            SinceUtc = sinceUtc,
            UntilUtc = untilUtc,
            LatestSnapshotOnly = settings.LatestOnly,
            MaxSnapshots = settings.MaxSnapshots,
            AlertThresholds = new CertificateInventoryNativeCtDiagnosticsAlertThresholds {
                MaxFailedDiagnostics = settings.MaxFailed,
                MaxCircuitOpenDiagnostics = settings.MaxCircuitOpen,
                MaxLagAfter = settings.MaxLagAfter
            }
        };
        var health = monitor.BuildInventoryNativeCtDiagnosticsHealth(query);

        if (!string.IsNullOrWhiteSpace(settings.CsvPath)) {
            try {
                WriteCsv(health, settings.CsvPath!);
                CliOutput.Note($"CSV written: {settings.CsvPath}");
            } catch (Exception ex) {
                CliOutput.Error($"Failed to write CSV: {ex.Message}");
                return Task.FromResult(1);
            }
        }

        if (!string.IsNullOrWhiteSpace(settings.NdjsonPath)) {
            try {
                WriteNdjson(health, settings.NdjsonPath!);
                CliOutput.Note($"NDJSON written: {settings.NdjsonPath}");
            } catch (Exception ex) {
                CliOutput.Error($"Failed to write NDJSON: {ex.Message}");
                return Task.FromResult(1);
            }
        }

        if (settings.Json) {
            Console.WriteLine(JsonSerializer.Serialize(health, JsonOptions.Default));
            return Task.FromResult(ResolveExitCode(health, settings, false));
        }

        var summary = new KeyValueList();
        summary.Value("Loaded Snapshots", health.LoadedSnapshotCount.ToString());
        summary.Value("Returned Snapshots", health.ReturnedSnapshotCount.ToString());
        summary.Value("Breached Snapshots", health.BreachedSnapshotCount.ToString());
        summary.Value("Latest Snapshot", health.LatestSnapshotCapturedAtUtc?.UtcDateTime.ToString("yyyy-MM-dd HH:mm:ss") ?? "-");
        summary.Value("Latest Status", health.LatestStatus);
        summary.Value("Last Breach", health.LastBreachCapturedAtUtc?.UtcDateTime.ToString("yyyy-MM-dd HH:mm:ss") ?? "-");
        summary.Value("Threshold MaxFailed", health.AlertThresholds.MaxFailedDiagnostics?.ToString() ?? "-");
        summary.Value("Threshold MaxCircuitOpen", health.AlertThresholds.MaxCircuitOpenDiagnostics?.ToString() ?? "-");
        summary.Value("Threshold MaxLagAfter", health.AlertThresholds.MaxLagAfter?.ToString() ?? "-");
        CliOutput.WriteSummary("Native CT health", summary);

        if (health.Snapshots.Count > 0) {
            var rows = new Table { Title = "Native CT Health Timeline" };
            rows.Column("Captured (UTC)");
            rows.Column("Status");
            rows.Column("Diagnostics");
            rows.Column("Failed");
            rows.Column("CircuitOpen");
            rows.Column("Max LagAfter");
            rows.Column("Breaches");

            foreach (var row in health.Snapshots) {
                var breachSummary = row.Breaches.Count == 0 ? "-" : string.Join(" | ", row.Breaches);
                rows.PlainRow(
                    row.CapturedAtUtc.UtcDateTime.ToString("yyyy-MM-dd HH:mm:ss"),
                    row.Status,
                    row.DiagnosticCount.ToString(),
                    row.FailedCount.ToString(),
                    row.CircuitOpenCount.ToString(),
                    row.HighestLagAfter?.ToString() ?? "-",
                    breachSummary);
            }

            Terminal.Write(rows);
        } else {
            CliOutput.Warning("No snapshots matched the requested CT health window.");
        }

        return Task.FromResult(ResolveExitCode(health, settings, true));
    }

    private static int ResolveExitCode(
        CertificateInventoryNativeCtDiagnosticsHealthSummary health,
        CertificateInventoryCtHealthSettings settings,
        bool renderMessages) {
        if (settings.NoFailOnThresholdBreach) {
            return 0;
        }

        var breached = settings.FailOnAnyBreach
            ? health.BreachedSnapshotCount > 0
            : health.Snapshots.Count > 0 && health.Snapshots[0].ThresholdBreached;
        if (!breached) {
            return 0;
        }

        if (renderMessages) {
            if (settings.FailOnAnyBreach) {
                CliOutput.Error("Threshold breached in one or more returned snapshots.");
            } else {
                CliOutput.Error("Threshold breached in latest returned snapshot.");
            }

            foreach (var message in health.LatestBreachMessages) {
                CliOutput.Error($"Breach detail: {message}");
            }
        }

        return 2;
    }

    private static void WriteCsv(CertificateInventoryNativeCtDiagnosticsHealthSummary health, string path) {
        var fullPath = Path.GetFullPath(path);
        var directory = Path.GetDirectoryName(fullPath);
        if (!string.IsNullOrWhiteSpace(directory)) {
            Directory.CreateDirectory(directory);
        }

        var sb = new StringBuilder();
        sb.AppendLine("CapturedAtUtc,Status,ThresholdBreached,DiagnosticCount,FailedCount,CircuitOpenCount,HighestLagAfter,Breaches,LoadedSnapshotCount,ReturnedSnapshotCount,BreachedSnapshotCount,LatestStatus,LastBreachCapturedAtUtc,ThresholdMaxFailed,ThresholdMaxCircuitOpen,ThresholdMaxLagAfter");
        foreach (var row in health.Snapshots) {
            sb.Append(CertificateInventoryCommandHelpers.EscapeCsv(row.CapturedAtUtc.UtcDateTime.ToString("O")));
            sb.Append(',');
            sb.Append(CertificateInventoryCommandHelpers.EscapeCsv(row.Status));
            sb.Append(',');
            sb.Append(row.ThresholdBreached);
            sb.Append(',');
            sb.Append(row.DiagnosticCount);
            sb.Append(',');
            sb.Append(row.FailedCount);
            sb.Append(',');
            sb.Append(row.CircuitOpenCount);
            sb.Append(',');
            sb.Append(row.HighestLagAfter.HasValue ? row.HighestLagAfter.Value.ToString() : string.Empty);
            sb.Append(',');
            sb.Append(CertificateInventoryCommandHelpers.EscapeCsv(string.Join(" | ", row.Breaches)));
            sb.Append(',');
            sb.Append(health.LoadedSnapshotCount);
            sb.Append(',');
            sb.Append(health.ReturnedSnapshotCount);
            sb.Append(',');
            sb.Append(health.BreachedSnapshotCount);
            sb.Append(',');
            sb.Append(CertificateInventoryCommandHelpers.EscapeCsv(health.LatestStatus));
            sb.Append(',');
            sb.Append(CertificateInventoryCommandHelpers.EscapeCsv(health.LastBreachCapturedAtUtc?.UtcDateTime.ToString("O") ?? string.Empty));
            sb.Append(',');
            sb.Append(health.AlertThresholds.MaxFailedDiagnostics.HasValue ? health.AlertThresholds.MaxFailedDiagnostics.Value.ToString() : string.Empty);
            sb.Append(',');
            sb.Append(health.AlertThresholds.MaxCircuitOpenDiagnostics.HasValue ? health.AlertThresholds.MaxCircuitOpenDiagnostics.Value.ToString() : string.Empty);
            sb.Append(',');
            sb.Append(health.AlertThresholds.MaxLagAfter.HasValue ? health.AlertThresholds.MaxLagAfter.Value.ToString() : string.Empty);
            sb.AppendLine();
        }

        CertificateInventoryCommandHelpers.WriteUtf8Text(fullPath, sb.ToString());
    }

    private static void WriteNdjson(CertificateInventoryNativeCtDiagnosticsHealthSummary health, string path) {
        var fullPath = Path.GetFullPath(path);
        var directory = Path.GetDirectoryName(fullPath);
        if (!string.IsNullOrWhiteSpace(directory)) {
            Directory.CreateDirectory(directory);
        }

        var sb = new StringBuilder();
        foreach (var row in health.Snapshots) {
            sb.AppendLine(CertificateInventoryCommandHelpers.SerializeJsonLine(new {
                RowType = "Snapshot",
                row.CapturedAtUtc,
                row.Status,
                row.ThresholdBreached,
                row.DiagnosticCount,
                row.FailedCount,
                row.CircuitOpenCount,
                row.HighestLagAfter,
                row.Breaches,
                health.LoadedSnapshotCount,
                health.ReturnedSnapshotCount,
                health.BreachedSnapshotCount,
                health.LatestStatus,
                health.LastBreachCapturedAtUtc,
                health.AlertThresholds.MaxFailedDiagnostics,
                health.AlertThresholds.MaxCircuitOpenDiagnostics,
                health.AlertThresholds.MaxLagAfter
            }));
        }

        CertificateInventoryCommandHelpers.WriteUtf8Text(fullPath, sb.ToString());
    }
}
