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
/// Settings for <see cref="CertificateInventorySnapshotsCommand"/>.
/// </summary>
internal sealed class CertificateInventorySnapshotsSettings {
    /// <summary>Certificate monitor cache directory (defaults to system temp path).</summary>
    public string? CacheDirectory { get; set; }

    /// <summary>Only include snapshots captured since this UTC timestamp.</summary>
    public DateTime? SinceUtc { get; set; }

    /// <summary>Only include snapshots captured up to this UTC timestamp.</summary>
    public DateTime? UntilUtc { get; set; }

    /// <summary>Maximum snapshot rows returned.</summary>
    public int MaxSnapshots { get; set; } = 200;

    /// <summary>Output JSON instead of tables.</summary>
    public bool Json { get; set; }

    /// <summary>Optional CSV output path for snapshot catalog rows.</summary>
    public string? CsvPath { get; set; }

    /// <summary>Optional NDJSON output path for snapshot catalog rows (one JSON object per line).</summary>
    public string? NdjsonPath { get; set; }
}

/// <summary>
/// Lists persisted certificate inventory snapshots with high-level metrics.
/// </summary>
internal sealed class CertificateInventorySnapshotsCommand {
    private sealed class SnapshotCatalogResult {
        public DateTimeOffset? SinceUtc { get; set; }
        public DateTimeOffset? UntilUtc { get; set; }
        public int LoadedSnapshotCount { get; set; }
        public int ReturnedSnapshotCount { get; set; }
        public int ExcludedByUntilCount { get; set; }
        public List<SnapshotCatalogRow> Snapshots { get; set; } = new();
    }

    private sealed class SnapshotCatalogRow {
        public DateTimeOffset CapturedAtUtc { get; set; }
        public int Port { get; set; }
        public int EntryCount { get; set; }
        public int UniqueEndpointCount { get; set; }
        public int ValidEntryCount { get; set; }
        public int ExpiredEntryCount { get; set; }
        public int MissingServerAuthEntryCount { get; set; }
        public int ClientAuthEntryCount { get; set; }
        public int IncompleteChainEntryCount { get; set; }
        public int CtTemplateErrorEntryCount { get; set; }
        public int NativeCtDiagnosticCount { get; set; }
        public int NativeCtFailedCount { get; set; }
        public int NativeCtCircuitOpenCount { get; set; }
    }

    [RequiresUnreferencedCode("Calls System.Text.Json.JsonSerializer.Serialize<TValue>(TValue, JsonSerializerOptions)")]
    [RequiresDynamicCode("Calls System.Text.Json.JsonSerializer.Serialize<TValue>(TValue, JsonSerializerOptions)")]
    public Task<int> ExecuteAsync(CertificateInventorySnapshotsSettings settings, CancellationToken cancellationToken) {
        if (settings == null) {
            throw new ArgumentNullException(nameof(settings));
        }

        if (settings.MaxSnapshots < 0) {
            CliOutput.Error("--max-snapshots must be 0 or greater.");
            return Task.FromResult(ExitCode.Usage);
        }

        var sinceUtc = CertificateInventoryCommandHelpers.ToUtc(settings.SinceUtc);
        var untilUtc = CertificateInventoryCommandHelpers.ToUtc(settings.UntilUtc);
        if (sinceUtc.HasValue && untilUtc.HasValue && sinceUtc.Value > untilUtc.Value) {
            CliOutput.Error("--since-utc must be less than or equal to --until-utc.");
            return Task.FromResult(ExitCode.Usage);
        }

        var cacheDirectory = CertificateInventoryCommandHelpers.ResolveCacheDirectory(settings.CacheDirectory);
        var monitor = new CertificateMonitor {
            CacheDirectory = cacheDirectory,
            PersistInventorySnapshots = false
        };

        var loadedSnapshots = monitor.LoadInventorySnapshots(sinceUtc);
        var filteredByUntil = loadedSnapshots
            .Where(snapshot => !untilUtc.HasValue || snapshot.CapturedAtUtc <= untilUtc.Value)
            .ToList();

        var rows = filteredByUntil
            .OrderByDescending(snapshot => snapshot.CapturedAtUtc)
            .Take(settings.MaxSnapshots)
            .Select(BuildRow)
            .ToList();

        var result = new SnapshotCatalogResult {
            SinceUtc = sinceUtc,
            UntilUtc = untilUtc,
            LoadedSnapshotCount = loadedSnapshots.Count,
            ReturnedSnapshotCount = rows.Count,
            ExcludedByUntilCount = loadedSnapshots.Count - filteredByUntil.Count,
            Snapshots = rows
        };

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
            return Task.FromResult(0);
        }

        if (rows.Count == 0) {
            CliOutput.Warning($"No inventory snapshots found in: {cacheDirectory}");
            return Task.FromResult(0);
        }

        var summary = new KeyValueList();
        summary.Value("Loaded Snapshots", result.LoadedSnapshotCount.ToString());
        summary.Value("Returned Snapshots", result.ReturnedSnapshotCount.ToString());
        if (result.ExcludedByUntilCount > 0) {
            summary.Value("Excluded by UntilUtc", result.ExcludedByUntilCount.ToString());
        }
        summary.Value("SinceUtc", sinceUtc?.UtcDateTime.ToString("yyyy-MM-dd HH:mm:ss") ?? "-");
        summary.Value("UntilUtc", untilUtc?.UtcDateTime.ToString("yyyy-MM-dd HH:mm:ss") ?? "-");
        CliOutput.WriteSummary("Certificate snapshots", summary);

        var rowsTable = new Table();
        rowsTable.Title = "Certificate Inventory Snapshots";
        rowsTable.Column("Captured (UTC)");
        rowsTable.Column("Port");
        rowsTable.Column("Entries");
        rowsTable.Column("Unique Endpoints");
        rowsTable.Column("Valid");
        rowsTable.Column("Expired");
        rowsTable.Column("No ServerAuth");
        rowsTable.Column("ClientAuth");
        rowsTable.Column("Incomplete Chains");
        rowsTable.Column("CT Template Errors");
        rowsTable.Column("CT Diag");
        rowsTable.Column("CT Failed");
        rowsTable.Column("CT CircuitOpen");

        foreach (var row in rows) {
            rowsTable.PlainRow(
                row.CapturedAtUtc.UtcDateTime.ToString("yyyy-MM-dd HH:mm:ss"),
                row.Port.ToString(),
                row.EntryCount.ToString(),
                row.UniqueEndpointCount.ToString(),
                row.ValidEntryCount.ToString(),
                row.ExpiredEntryCount.ToString(),
                row.MissingServerAuthEntryCount.ToString(),
                row.ClientAuthEntryCount.ToString(),
                row.IncompleteChainEntryCount.ToString(),
                row.CtTemplateErrorEntryCount.ToString(),
                row.NativeCtDiagnosticCount.ToString(),
                row.NativeCtFailedCount.ToString(),
                row.NativeCtCircuitOpenCount.ToString());
        }

        Terminal.Write(rowsTable);
        return Task.FromResult(0);
    }

    private static SnapshotCatalogRow BuildRow(CertificateInventorySnapshot snapshot) {
        var entries = snapshot.Entries ?? new List<CertificateInventoryEntry>();
        var endpointSet = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var validCount = 0;
        var expiredCount = 0;
        var missingServerAuthCount = 0;
        var clientAuthCount = 0;
        var incompleteChainCount = 0;
        var ctTemplateErrorCount = 0;
        var nativeCtDiagnosticCount = 0;
        var nativeCtFailedCount = 0;
        var nativeCtCircuitOpenCount = 0;

        foreach (var entry in entries) {
            if (entry == null) {
                continue;
            }

            var host = entry.ResolvedHost ?? entry.Host;
            var port = entry.Port > 0 ? entry.Port : 443;
            endpointSet.Add($"{host}:{port}");

            if (entry.Valid) {
                validCount++;
            }
            if (entry.Expired) {
                expiredCount++;
            }
            if (!entry.AllowsServerAuthentication) {
                missingServerAuthCount++;
            }
            if (entry.AllowsClientAuthentication) {
                clientAuthCount++;
            }
            if (!entry.ChainComplete && entry.IsReachable && !entry.IsSelfSigned) {
                incompleteChainCount++;
            }

            if (entry.CtTemplateFormatErrors != null &&
                entry.CtTemplateFormatErrors.Any(error => !string.IsNullOrWhiteSpace(error))) {
                ctTemplateErrorCount++;
            }
        }

        if (snapshot.NativeCtLogDiagnostics != null && snapshot.NativeCtLogDiagnostics.Count > 0) {
            nativeCtDiagnosticCount = snapshot.NativeCtLogDiagnostics.Count;
            nativeCtFailedCount = snapshot.NativeCtLogDiagnostics.Count(diagnostic =>
                diagnostic != null && string.Equals(diagnostic.State, "Failed", StringComparison.OrdinalIgnoreCase));
            nativeCtCircuitOpenCount = snapshot.NativeCtLogDiagnostics.Count(diagnostic =>
                diagnostic != null && string.Equals(diagnostic.State, "CircuitOpen", StringComparison.OrdinalIgnoreCase));
        } else if (snapshot.NativeCtLogDiagnosticsRaw != null && snapshot.NativeCtLogDiagnosticsRaw.Count > 0) {
            nativeCtDiagnosticCount = snapshot.NativeCtLogDiagnosticsRaw.Count;
            nativeCtFailedCount = snapshot.NativeCtLogDiagnosticsRaw.Count(line =>
                !string.IsNullOrWhiteSpace(line) && line.IndexOf("state=Failed", StringComparison.OrdinalIgnoreCase) >= 0);
            nativeCtCircuitOpenCount = snapshot.NativeCtLogDiagnosticsRaw.Count(line =>
                !string.IsNullOrWhiteSpace(line) && line.IndexOf("state=CircuitOpen", StringComparison.OrdinalIgnoreCase) >= 0);
        }

        return new SnapshotCatalogRow {
            CapturedAtUtc = snapshot.CapturedAtUtc,
            Port = snapshot.Port,
            EntryCount = entries.Count,
            UniqueEndpointCount = endpointSet.Count,
            ValidEntryCount = validCount,
            ExpiredEntryCount = expiredCount,
            MissingServerAuthEntryCount = missingServerAuthCount,
            ClientAuthEntryCount = clientAuthCount,
            IncompleteChainEntryCount = incompleteChainCount,
            CtTemplateErrorEntryCount = ctTemplateErrorCount,
            NativeCtDiagnosticCount = nativeCtDiagnosticCount,
            NativeCtFailedCount = nativeCtFailedCount,
            NativeCtCircuitOpenCount = nativeCtCircuitOpenCount
        };
    }

    private static void WriteCsv(SnapshotCatalogResult result, string path) {
        var fullPath = Path.GetFullPath(path);
        var directory = Path.GetDirectoryName(fullPath);
        if (!string.IsNullOrWhiteSpace(directory)) {
            Directory.CreateDirectory(directory);
        }

        var sb = new StringBuilder();
        sb.AppendLine("CapturedAtUtc,Port,EntryCount,UniqueEndpointCount,ValidEntryCount,ExpiredEntryCount,MissingServerAuthEntryCount,ClientAuthEntryCount,IncompleteChainEntryCount,CtTemplateErrorEntryCount,NativeCtDiagnosticCount,NativeCtFailedCount,NativeCtCircuitOpenCount,LoadedSnapshotCount,ReturnedSnapshotCount,ExcludedByUntilCount,SinceUtc,UntilUtc");
        var sinceUtc = result.SinceUtc?.UtcDateTime.ToString("O") ?? string.Empty;
        var untilUtc = result.UntilUtc?.UtcDateTime.ToString("O") ?? string.Empty;
        foreach (var row in result.Snapshots) {
            sb.Append(CertificateInventoryCommandHelpers.EscapeCsv(row.CapturedAtUtc.UtcDateTime.ToString("O")));
            sb.Append(',');
            sb.Append(row.Port);
            sb.Append(',');
            sb.Append(row.EntryCount);
            sb.Append(',');
            sb.Append(row.UniqueEndpointCount);
            sb.Append(',');
            sb.Append(row.ValidEntryCount);
            sb.Append(',');
            sb.Append(row.ExpiredEntryCount);
            sb.Append(',');
            sb.Append(row.MissingServerAuthEntryCount);
            sb.Append(',');
            sb.Append(row.ClientAuthEntryCount);
            sb.Append(',');
            sb.Append(row.IncompleteChainEntryCount);
            sb.Append(',');
            sb.Append(row.CtTemplateErrorEntryCount);
            sb.Append(',');
            sb.Append(row.NativeCtDiagnosticCount);
            sb.Append(',');
            sb.Append(row.NativeCtFailedCount);
            sb.Append(',');
            sb.Append(row.NativeCtCircuitOpenCount);
            sb.Append(',');
            sb.Append(result.LoadedSnapshotCount);
            sb.Append(',');
            sb.Append(result.ReturnedSnapshotCount);
            sb.Append(',');
            sb.Append(result.ExcludedByUntilCount);
            sb.Append(',');
            sb.Append(CertificateInventoryCommandHelpers.EscapeCsv(sinceUtc));
            sb.Append(',');
            sb.Append(CertificateInventoryCommandHelpers.EscapeCsv(untilUtc));
            sb.AppendLine();
        }

        CertificateInventoryCommandHelpers.WriteUtf8Text(fullPath, sb.ToString());
    }

    private static void WriteNdjson(SnapshotCatalogResult result, string path) {
        var fullPath = Path.GetFullPath(path);
        var directory = Path.GetDirectoryName(fullPath);
        if (!string.IsNullOrWhiteSpace(directory)) {
            Directory.CreateDirectory(directory);
        }

        var sb = new StringBuilder();
        foreach (var row in result.Snapshots) {
            sb.AppendLine(CertificateInventoryCommandHelpers.SerializeJsonLine(new {
                RowType = "Snapshot",
                row.CapturedAtUtc,
                row.Port,
                row.EntryCount,
                row.UniqueEndpointCount,
                row.ValidEntryCount,
                row.ExpiredEntryCount,
                row.MissingServerAuthEntryCount,
                row.ClientAuthEntryCount,
                row.IncompleteChainEntryCount,
                row.CtTemplateErrorEntryCount,
                row.NativeCtDiagnosticCount,
                row.NativeCtFailedCount,
                row.NativeCtCircuitOpenCount,
                result.LoadedSnapshotCount,
                result.ReturnedSnapshotCount,
                result.ExcludedByUntilCount,
                result.SinceUtc,
                result.UntilUtc
            }));
        }

        CertificateInventoryCommandHelpers.WriteUtf8Text(fullPath, sb.ToString());
    }
}
