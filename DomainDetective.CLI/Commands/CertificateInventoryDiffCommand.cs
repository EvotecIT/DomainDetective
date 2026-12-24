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
/// Settings for <see cref="CertificateInventoryDiffCommand"/>.
/// </summary>
internal sealed class CertificateInventoryDiffSettings {
    /// <summary>Certificate monitor cache directory (defaults to system temp path).</summary>
    public string? CacheDirectory { get; set; }

    /// <summary>Only include snapshots captured since this UTC timestamp.</summary>
    public DateTime? SinceUtc { get; set; }

    /// <summary>Timestamp selector for the previous snapshot.</summary>
    public DateTime? PreviousUtc { get; set; }

    /// <summary>Zero-based selector for previous snapshot from latest to oldest (0 = latest).</summary>
    public int? PreviousIndex { get; set; }

    /// <summary>Timestamp selector for the current snapshot.</summary>
    public DateTime? CurrentUtc { get; set; }

    /// <summary>Zero-based selector for current snapshot from latest to oldest (0 = latest).</summary>
    public int? CurrentIndex { get; set; }

    /// <summary>Include unchanged endpoints in output.</summary>
    public bool IncludeUnchanged { get; set; }

    /// <summary>Maximum endpoint rows returned.</summary>
    public int MaxEndpoints { get; set; } = 500;

    /// <summary>Output JSON instead of tables.</summary>
    public bool Json { get; set; }

    /// <summary>Optional CSV output path for endpoint diff rows.</summary>
    public string? CsvPath { get; set; }

    /// <summary>Optional NDJSON output path for endpoint diff rows (one JSON object per line).</summary>
    public string? NdjsonPath { get; set; }
}

/// <summary>
/// Compares two persisted certificate inventory snapshots and shows endpoint deltas.
/// </summary>
internal sealed class CertificateInventoryDiffCommand {
    [RequiresUnreferencedCode("Calls System.Text.Json.JsonSerializer.Serialize<TValue>(TValue, JsonSerializerOptions)")]
    [RequiresDynamicCode("Calls System.Text.Json.JsonSerializer.Serialize<TValue>(TValue, JsonSerializerOptions)")]
    public Task<int> ExecuteAsync(CertificateInventoryDiffSettings settings, CancellationToken cancellationToken) {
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

        var cacheDirectory = CertificateInventoryCommandHelpers.ResolveCacheDirectory(settings.CacheDirectory);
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

        var diff = monitor.BuildInventoryDiff(
            sinceUtc: sinceUtc,
            previousCapturedAtUtc: previousCapturedAtUtc,
            currentCapturedAtUtc: currentCapturedAtUtc,
            includeUnchanged: settings.IncludeUnchanged,
            maxEndpoints: settings.MaxEndpoints);

        if (!string.IsNullOrWhiteSpace(settings.CsvPath)) {
            try {
                WriteCsv(diff, settings.CsvPath!);
                CliOutput.Note($"CSV written: {settings.CsvPath}");
            } catch (Exception ex) {
                CliOutput.Error($"Failed to write CSV: {ex.Message}");
                return Task.FromResult(1);
            }
        }

        if (!string.IsNullOrWhiteSpace(settings.NdjsonPath)) {
            try {
                WriteNdjson(diff, settings.NdjsonPath!);
                CliOutput.Note($"NDJSON written: {settings.NdjsonPath}");
            } catch (Exception ex) {
                CliOutput.Error($"Failed to write NDJSON: {ex.Message}");
                return Task.FromResult(1);
            }
        }

        if (settings.Json) {
            Console.WriteLine(JsonSerializer.Serialize(diff, JsonOptions.Default));
            return Task.FromResult(0);
        }

        if (!diff.CurrentCapturedAtUtc.HasValue && !diff.PreviousCapturedAtUtc.HasValue) {
            CliOutput.Warning($"No inventory snapshots found in: {cacheDirectory}");
            return Task.FromResult(0);
        }

        var summary = new KeyValueList();
        summary.Value("Requested Previous Snapshot", diff.RequestedPreviousCapturedAtUtc?.UtcDateTime.ToString("yyyy-MM-dd HH:mm:ss") ?? "-");
        summary.Value("Requested Current Snapshot", diff.RequestedCurrentCapturedAtUtc?.UtcDateTime.ToString("yyyy-MM-dd HH:mm:ss") ?? "-");
        summary.Value("Previous Snapshot", diff.PreviousCapturedAtUtc?.UtcDateTime.ToString("yyyy-MM-dd HH:mm:ss") ?? "-");
        summary.Value("Current Snapshot", diff.CurrentCapturedAtUtc?.UtcDateTime.ToString("yyyy-MM-dd HH:mm:ss") ?? "-");
        summary.Value("Previous Endpoints", diff.PreviousEndpointCount.ToString());
        summary.Value("Current Endpoints", diff.CurrentEndpointCount.ToString());
        summary.Value("Added", diff.AddedCount.ToString());
        summary.Value("Removed", diff.RemovedCount.ToString());
        summary.Value("Changed", diff.ChangedCount.ToString());
        summary.Value("Unchanged", diff.UnchangedCount.ToString());
        summary.Value("Returned Rows", diff.Endpoints.Count.ToString());
        CliOutput.WriteSummary("Certificate snapshot diff", summary);

        if (diff.Warnings.Count > 0) {
            foreach (var warning in diff.Warnings) {
                if (string.IsNullOrWhiteSpace(warning)) {
                    continue;
                }

                CliOutput.Warning($"Warning: {warning}");
            }
        }

        if (diff.Endpoints.Count == 0) {
            CliOutput.Warning("No endpoint deltas to display.");
            return Task.FromResult(0);
        }

        var rows = new Table();
        rows.Title = "Certificate Snapshot Diff";
        rows.Column("Host");
        rows.Column("Port");
        rows.Column("Vantage");
        rows.Column("Service");
        rows.Column("Status");
        rows.Column("Reasons");
        rows.Column("Issuer");
        rows.Column("Root");
        rows.Column("Expiry");
        foreach (var endpoint in diff.Endpoints.OrderBy(x => x.Host, StringComparer.OrdinalIgnoreCase).ThenBy(x => x.Port)) {
            var reasons = endpoint.ChangeReasons.Count > 0 ? string.Join(",", endpoint.ChangeReasons) : "-";
            var issuer = endpoint.CurrentIssuer ?? endpoint.PreviousIssuer ?? "-";
            var root = endpoint.CurrentRoot ?? endpoint.PreviousRoot ?? "-";
            var expiry = endpoint.CurrentNotAfterUtc?.UtcDateTime.ToString("yyyy-MM-dd") ??
                         endpoint.PreviousNotAfterUtc?.UtcDateTime.ToString("yyyy-MM-dd") ??
                         "-";
            rows.PlainRow(
                endpoint.Host,
                endpoint.Port.ToString(),
                endpoint.ProbeVantage,
                (endpoint.CurrentService ?? endpoint.PreviousService ?? "-"),
                endpoint.Status,
                reasons,
                issuer,
                root,
                expiry);
        }
        Terminal.Write(rows);

        return Task.FromResult(0);
    }

    private static void WriteCsv(CertificateInventoryDiffSummary diff, string path) {
        var fullPath = Path.GetFullPath(path);
        var directory = Path.GetDirectoryName(fullPath);
        if (!string.IsNullOrWhiteSpace(directory)) {
            Directory.CreateDirectory(directory);
        }

        var warnings = string.Join("|", diff.Warnings.Where(warning => !string.IsNullOrWhiteSpace(warning)));
        var requestedPrevious = diff.RequestedPreviousCapturedAtUtc?.UtcDateTime.ToString("O") ?? string.Empty;
        var requestedCurrent = diff.RequestedCurrentCapturedAtUtc?.UtcDateTime.ToString("O") ?? string.Empty;
        var previousSnapshot = diff.PreviousCapturedAtUtc?.UtcDateTime.ToString("O") ?? string.Empty;
        var currentSnapshot = diff.CurrentCapturedAtUtc?.UtcDateTime.ToString("O") ?? string.Empty;

        var sb = new StringBuilder();
        sb.AppendLine("Host,Port,ProbeVantage,Status,ChangeReasons,PreviousService,CurrentService,PreviousIssuer,CurrentIssuer,PreviousRoot,CurrentRoot,PreviousThumbprint,CurrentThumbprint,PreviousNotAfterUtc,CurrentNotAfterUtc,PreviousValid,CurrentValid,PreviousChainComplete,CurrentChainComplete,PreviousHostnameMatch,CurrentHostnameMatch,RequestedPreviousSnapshotUtc,RequestedCurrentSnapshotUtc,PreviousSnapshotUtc,CurrentSnapshotUtc,Warnings");
        foreach (var endpoint in diff.Endpoints) {
            sb.Append(CertificateInventoryCommandHelpers.EscapeCsv(endpoint.Host));
            sb.Append(',');
            sb.Append(endpoint.Port);
            sb.Append(',');
            sb.Append(CertificateInventoryCommandHelpers.EscapeCsv(endpoint.ProbeVantage));
            sb.Append(',');
            sb.Append(CertificateInventoryCommandHelpers.EscapeCsv(endpoint.Status));
            sb.Append(',');
            sb.Append(CertificateInventoryCommandHelpers.EscapeCsv(string.Join("|", endpoint.ChangeReasons)));
            sb.Append(',');
            sb.Append(CertificateInventoryCommandHelpers.EscapeCsv(endpoint.PreviousService));
            sb.Append(',');
            sb.Append(CertificateInventoryCommandHelpers.EscapeCsv(endpoint.CurrentService));
            sb.Append(',');
            sb.Append(CertificateInventoryCommandHelpers.EscapeCsv(endpoint.PreviousIssuer));
            sb.Append(',');
            sb.Append(CertificateInventoryCommandHelpers.EscapeCsv(endpoint.CurrentIssuer));
            sb.Append(',');
            sb.Append(CertificateInventoryCommandHelpers.EscapeCsv(endpoint.PreviousRoot));
            sb.Append(',');
            sb.Append(CertificateInventoryCommandHelpers.EscapeCsv(endpoint.CurrentRoot));
            sb.Append(',');
            sb.Append(CertificateInventoryCommandHelpers.EscapeCsv(endpoint.PreviousThumbprint));
            sb.Append(',');
            sb.Append(CertificateInventoryCommandHelpers.EscapeCsv(endpoint.CurrentThumbprint));
            sb.Append(',');
            sb.Append(CertificateInventoryCommandHelpers.EscapeCsv(endpoint.PreviousNotAfterUtc?.UtcDateTime.ToString("O") ?? string.Empty));
            sb.Append(',');
            sb.Append(CertificateInventoryCommandHelpers.EscapeCsv(endpoint.CurrentNotAfterUtc?.UtcDateTime.ToString("O") ?? string.Empty));
            sb.Append(',');
            sb.Append(CertificateInventoryCommandHelpers.EscapeCsv(endpoint.PreviousValid?.ToString().ToLowerInvariant() ?? string.Empty));
            sb.Append(',');
            sb.Append(CertificateInventoryCommandHelpers.EscapeCsv(endpoint.CurrentValid?.ToString().ToLowerInvariant() ?? string.Empty));
            sb.Append(',');
            sb.Append(CertificateInventoryCommandHelpers.EscapeCsv(endpoint.PreviousChainComplete?.ToString().ToLowerInvariant() ?? string.Empty));
            sb.Append(',');
            sb.Append(CertificateInventoryCommandHelpers.EscapeCsv(endpoint.CurrentChainComplete?.ToString().ToLowerInvariant() ?? string.Empty));
            sb.Append(',');
            sb.Append(CertificateInventoryCommandHelpers.EscapeCsv(endpoint.PreviousHostnameMatch?.ToString().ToLowerInvariant() ?? string.Empty));
            sb.Append(',');
            sb.Append(CertificateInventoryCommandHelpers.EscapeCsv(endpoint.CurrentHostnameMatch?.ToString().ToLowerInvariant() ?? string.Empty));
            sb.Append(',');
            sb.Append(CertificateInventoryCommandHelpers.EscapeCsv(requestedPrevious));
            sb.Append(',');
            sb.Append(CertificateInventoryCommandHelpers.EscapeCsv(requestedCurrent));
            sb.Append(',');
            sb.Append(CertificateInventoryCommandHelpers.EscapeCsv(previousSnapshot));
            sb.Append(',');
            sb.Append(CertificateInventoryCommandHelpers.EscapeCsv(currentSnapshot));
            sb.Append(',');
            sb.Append(CertificateInventoryCommandHelpers.EscapeCsv(warnings));
            sb.AppendLine();
        }

        CertificateInventoryCommandHelpers.WriteUtf8Text(fullPath, sb.ToString());
    }

    private static void WriteNdjson(CertificateInventoryDiffSummary diff, string path) {
        var fullPath = Path.GetFullPath(path);
        var directory = Path.GetDirectoryName(fullPath);
        if (!string.IsNullOrWhiteSpace(directory)) {
            Directory.CreateDirectory(directory);
        }

        var sb = new StringBuilder();
        foreach (var endpoint in diff.Endpoints) {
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

