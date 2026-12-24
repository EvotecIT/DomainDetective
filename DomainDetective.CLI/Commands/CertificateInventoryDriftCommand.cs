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
/// Settings for <see cref="CertificateInventoryDriftCommand"/>.
/// </summary>
internal sealed class CertificateInventoryDriftSettings {
    /// <summary>Certificate monitor cache directory (defaults to system temp path).</summary>
    public string? CacheDirectory { get; set; }

    /// <summary>Only include snapshots captured since this UTC timestamp.</summary>
    public DateTime? SinceUtc { get; set; }

    /// <summary>Only return endpoints where drift was observed.</summary>
    public bool ChangedOnly { get; set; }

    /// <summary>Maximum endpoint rows returned.</summary>
    public int MaxEndpoints { get; set; } = 200;

    /// <summary>Optional minimum drift severity filter (none, low, medium, high).</summary>
    public string? MinimumSeverity { get; set; }

    /// <summary>Optional drift change-kind filter (repeat option to include multiple kinds).</summary>
    public string[]? ChangeKinds { get; set; }

    /// <summary>Optional change-kind matching mode (any or all).</summary>
    public string? ChangeKindMatchMode { get; set; }

    /// <summary>Output JSON instead of tables.</summary>
    public bool Json { get; set; }

    /// <summary>Optional CSV output path for endpoint drift rows.</summary>
    public string? CsvPath { get; set; }

    /// <summary>Optional NDJSON output path for endpoint drift rows (one JSON object per line).</summary>
    public string? NdjsonPath { get; set; }
}

/// <summary>
/// Displays endpoint-level certificate drift from persisted inventory snapshots.
/// </summary>
internal sealed class CertificateInventoryDriftCommand {
    [RequiresUnreferencedCode("Calls System.Text.Json.JsonSerializer.Serialize<TValue>(TValue, JsonSerializerOptions)")]
    [RequiresDynamicCode("Calls System.Text.Json.JsonSerializer.Serialize<TValue>(TValue, JsonSerializerOptions)")]
    public Task<int> ExecuteAsync(CertificateInventoryDriftSettings settings, CancellationToken cancellationToken) {
        if (settings == null) {
            throw new ArgumentNullException(nameof(settings));
        }

        if (settings.MaxEndpoints < 0) {
            CliOutput.Error("--max-endpoints must be 0 or greater.");
            return Task.FromResult(ExitCode.Usage);
        }

        if (!CertificateInventoryDriftAnalyzer.TryNormalizeSeverity(settings.MinimumSeverity, out var minimumSeverity)) {
            CliOutput.Error("--minimum-severity must be one of: none, low, medium, high.");
            return Task.FromResult(ExitCode.Usage);
        }

        if (!CertificateInventoryDriftAnalyzer.TryNormalizeChangeKindMatchMode(settings.ChangeKindMatchMode, out var changeKindMatchMode)) {
            CliOutput.Error("--change-kind-match must be one of: any, all.");
            return Task.FromResult(ExitCode.Usage);
        }

        var normalizedChangeKinds = new List<string>();
        var dedupeChangeKinds = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var rawChangeKind in settings.ChangeKinds ?? Array.Empty<string>()) {
            if (!CertificateInventoryDriftAnalyzer.TryNormalizeChangeKind(rawChangeKind, out var normalizedChangeKind) || string.IsNullOrWhiteSpace(normalizedChangeKind)) {
                CliOutput.Error("--change-kind must be one of: certificate, issuer, expiry, service, auth-profile, chain-source.");
                return Task.FromResult(ExitCode.Usage);
            }

            if (dedupeChangeKinds.Add(normalizedChangeKind)) {
                normalizedChangeKinds.Add(normalizedChangeKind);
            }
        }
        if (normalizedChangeKinds.Count == 0 && changeKindMatchMode.Equals("All", StringComparison.OrdinalIgnoreCase)) {
            CliOutput.Warning("--change-kind-match all has no effect without --change-kind.");
        }

        var cacheDirectory = CertificateInventoryCommandHelpers.ResolveCacheDirectory(settings.CacheDirectory);
        var monitor = new CertificateMonitor {
            CacheDirectory = cacheDirectory,
            PersistInventorySnapshots = false
        };

        var sinceUtc = CertificateInventoryCommandHelpers.ToUtc(settings.SinceUtc);
        var drift = monitor.BuildInventoryDrift(
            sinceUtc: sinceUtc,
            changedOnly: settings.ChangedOnly,
            maxEndpoints: settings.MaxEndpoints,
            minimumSeverity: minimumSeverity,
            requiredChangeKinds: normalizedChangeKinds,
            changeKindMatchMode: changeKindMatchMode);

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
            var json = JsonSerializer.Serialize(drift, JsonOptions.Default);
            Console.WriteLine(json);
            return Task.FromResult(0);
        }

        if (drift.SnapshotCount == 0) {
            CliOutput.Warning($"No inventory snapshots found in: {cacheDirectory}");
            return Task.FromResult(0);
        }

        Terminal.Write(CertificateInventoryConsoleView.Build(drift, drift.Endpoints.Count));

        return Task.FromResult(0);
    }

    private static void WriteCsv(CertificateInventoryDriftSummary drift, string path) {
        var fullPath = Path.GetFullPath(path);
        var directory = Path.GetDirectoryName(fullPath);
        if (!string.IsNullOrWhiteSpace(directory)) {
            Directory.CreateDirectory(directory);
        }

        var sb = new StringBuilder();
        sb.AppendLine("Host,Port,Service,ProbeVantage,ObservationCount,DistinctCertificateCount,DriftSeverity,FirstSeenUtc,LastSeenUtc,LastChangedAtUtc,PreviousCertificateId,CurrentCertificateId,PreviousIssuer,CurrentIssuer,PreviousNotAfterUtc,CurrentNotAfterUtc,PreviousAuthenticationProfile,CurrentAuthenticationProfile,PreviousChainSource,CurrentChainSource,CertificateChanged,IssuerChanged,ExpiryChanged,ServiceChanged,AuthenticationProfileChanged,ChainSourceChanged,ChangeKinds");
        foreach (var endpoint in drift.Endpoints) {
            sb.Append(CertificateInventoryCommandHelpers.EscapeCsv(endpoint.Host));
            sb.Append(',');
            sb.Append(endpoint.Port);
            sb.Append(',');
            sb.Append(CertificateInventoryCommandHelpers.EscapeCsv(endpoint.Service));
            sb.Append(',');
            sb.Append(CertificateInventoryCommandHelpers.EscapeCsv(endpoint.ProbeVantage));
            sb.Append(',');
            sb.Append(endpoint.ObservationCount);
            sb.Append(',');
            sb.Append(endpoint.DistinctCertificateCount);
            sb.Append(',');
            sb.Append(CertificateInventoryCommandHelpers.EscapeCsv(endpoint.DriftSeverity));
            sb.Append(',');
            sb.Append(CertificateInventoryCommandHelpers.EscapeCsv(endpoint.FirstSeenUtc?.UtcDateTime.ToString("O") ?? string.Empty));
            sb.Append(',');
            sb.Append(CertificateInventoryCommandHelpers.EscapeCsv(endpoint.LastSeenUtc?.UtcDateTime.ToString("O") ?? string.Empty));
            sb.Append(',');
            sb.Append(CertificateInventoryCommandHelpers.EscapeCsv(endpoint.LastChangedAtUtc?.UtcDateTime.ToString("O") ?? string.Empty));
            sb.Append(',');
            sb.Append(CertificateInventoryCommandHelpers.EscapeCsv(endpoint.PreviousCertificateId));
            sb.Append(',');
            sb.Append(CertificateInventoryCommandHelpers.EscapeCsv(endpoint.CurrentCertificateId));
            sb.Append(',');
            sb.Append(CertificateInventoryCommandHelpers.EscapeCsv(endpoint.PreviousIssuer));
            sb.Append(',');
            sb.Append(CertificateInventoryCommandHelpers.EscapeCsv(endpoint.CurrentIssuer));
            sb.Append(',');
            sb.Append(CertificateInventoryCommandHelpers.EscapeCsv(endpoint.PreviousNotAfterUtc?.UtcDateTime.ToString("O") ?? string.Empty));
            sb.Append(',');
            sb.Append(CertificateInventoryCommandHelpers.EscapeCsv(endpoint.CurrentNotAfterUtc?.UtcDateTime.ToString("O") ?? string.Empty));
            sb.Append(',');
            sb.Append(CertificateInventoryCommandHelpers.EscapeCsv(endpoint.PreviousAuthenticationProfile));
            sb.Append(',');
            sb.Append(CertificateInventoryCommandHelpers.EscapeCsv(endpoint.CurrentAuthenticationProfile));
            sb.Append(',');
            sb.Append(CertificateInventoryCommandHelpers.EscapeCsv(endpoint.PreviousChainSource));
            sb.Append(',');
            sb.Append(CertificateInventoryCommandHelpers.EscapeCsv(endpoint.CurrentChainSource));
            sb.Append(',');
            sb.Append(endpoint.CertificateChanged ? "true" : "false");
            sb.Append(',');
            sb.Append(endpoint.IssuerChanged ? "true" : "false");
            sb.Append(',');
            sb.Append(endpoint.ExpiryChanged ? "true" : "false");
            sb.Append(',');
            sb.Append(endpoint.ServiceChanged ? "true" : "false");
            sb.Append(',');
            sb.Append(endpoint.AuthenticationProfileChanged ? "true" : "false");
            sb.Append(',');
            sb.Append(endpoint.ChainSourceChanged ? "true" : "false");
            sb.Append(',');
            sb.Append(CertificateInventoryCommandHelpers.EscapeCsv(string.Join("|", endpoint.ChangeKinds)));
            sb.AppendLine();
        }

        CertificateInventoryCommandHelpers.WriteUtf8Text(fullPath, sb.ToString());
    }

    private static void WriteNdjson(CertificateInventoryDriftSummary drift, string path) {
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

}

