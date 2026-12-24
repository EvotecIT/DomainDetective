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

        var summary = new KeyValueList();
        summary.Value("Snapshots", drift.SnapshotCount.ToString());
        summary.Value("Endpoints (Total)", drift.EndpointCount.ToString());
        summary.Value("Endpoints Matching Filters", drift.EndpointsMatchingFilters.ToString());
        if (drift.EndpointsExcludedByFilters > 0) {
            summary.Value("Excluded by Filters", drift.EndpointsExcludedByFilters.ToString());
            summary.Value("Excluded by ChangedOnly", drift.EndpointsExcludedByChangedOnly.ToString());
            summary.Value("Excluded by Severity", drift.EndpointsExcludedByMinimumSeverity.ToString());
            summary.Value("Excluded by Change Kind", drift.EndpointsExcludedByChangeKindFilter.ToString());
        }
        summary.Value("Returned Endpoints", drift.Endpoints.Count.ToString());
        if (drift.EndpointsTruncatedByMaxEndpoints > 0) {
            summary.Value("Truncated by Max Endpoints", drift.EndpointsTruncatedByMaxEndpoints.ToString());
        }
        summary.Value("Minimum Severity", minimumSeverity ?? "None");
        summary.Value("Change Kind Filter", drift.AppliedChangeKinds.Count == 0 ? "Any" : string.Join(", ", drift.AppliedChangeKinds));
        if (drift.AppliedChangeKinds.Count > 0) {
            summary.Value("Change Kind Match", drift.AppliedChangeKindMatchMode);
        }
        summary.Value("Any Change", drift.EndpointsWithAnyChange.ToString());
        summary.Value("High Severity", drift.EndpointsWithHighSeverityDrift.ToString());
        summary.Value("Medium Severity", drift.EndpointsWithMediumSeverityDrift.ToString());
        summary.Value("Low Severity", drift.EndpointsWithLowSeverityDrift.ToString());
        summary.Value("Certificate Change", drift.EndpointsWithCertificateChange.ToString());
        summary.Value("Issuer Change", drift.EndpointsWithIssuerChange.ToString());
        summary.Value("Expiry Change", drift.EndpointsWithExpiryChange.ToString());
        summary.Value("Service Change", drift.EndpointsWithServiceChange.ToString());
        summary.Value("Auth Profile Change", drift.EndpointsWithAuthenticationProfileChange.ToString());
        summary.Value("Chain Source Change", drift.EndpointsWithChainSourceChange.ToString());
        CliOutput.WriteSummary("Certificate drift", summary);

        if (drift.Endpoints.Count == 0) {
            CliOutput.Warning("No endpoint drift rows to display.");
            return Task.FromResult(0);
        }

        var rows = new Table();
        rows.Title = "Certificate Drift";
        rows.Column("Host");
        rows.Column("Port");
        rows.Column("Service");
        rows.Column("Vantage");
        rows.Column("Obs");
        rows.Column("Distinct Certs");
        rows.Column("Severity");
        rows.Column("Changes");
        rows.Column("Changed");
        rows.Column("Last Change");
        rows.Column("Current Issuer");
        rows.Column("Current Expiry");
        rows.Column("Auth Profile");
        rows.Column("Chain Source");
        foreach (var endpoint in drift.Endpoints) {
            var changed = BuildChangedFlags(endpoint);
            var lastChange = endpoint.LastChangedAtUtc?.UtcDateTime.ToString("yyyy-MM-dd HH:mm:ss") ?? "-";
            var expiry = endpoint.CurrentNotAfterUtc?.UtcDateTime.ToString("yyyy-MM-dd") ?? "-";
            rows.PlainRow(
                endpoint.Host,
                endpoint.Port.ToString(),
                endpoint.Service,
                endpoint.ProbeVantage,
                endpoint.ObservationCount.ToString(),
                endpoint.DistinctCertificateCount.ToString(),
                endpoint.DriftSeverity,
                BuildChangeKinds(endpoint),
                changed,
                lastChange,
                (string.IsNullOrWhiteSpace(endpoint.CurrentIssuer) ? "-" : endpoint.CurrentIssuer!),
                expiry,
                (string.IsNullOrWhiteSpace(endpoint.CurrentAuthenticationProfile) ? "-" : endpoint.CurrentAuthenticationProfile!),
                NormalizeChainSource(endpoint.CurrentChainSource));
        }
        Terminal.Write(rows);
        CliOutput.Line("Flags: C=Certificate, I=Issuer, E=Expiry, S=Service, A=AuthProfile, H=ChainSource");

        return Task.FromResult(0);
    }

    private static string BuildChangedFlags(CertificateInventoryEndpointDrift endpoint) {
        var flags = string.Empty;
        if (endpoint.CertificateChanged) {
            flags += "C";
        }
        if (endpoint.IssuerChanged) {
            flags += "I";
        }
        if (endpoint.ExpiryChanged) {
            flags += "E";
        }
        if (endpoint.ServiceChanged) {
            flags += "S";
        }
        if (endpoint.AuthenticationProfileChanged) {
            flags += "A";
        }
        if (endpoint.ChainSourceChanged) {
            flags += "H";
        }

        return flags.Length == 0 ? "-" : flags;
    }

    private static string BuildChangeKinds(CertificateInventoryEndpointDrift endpoint) {
        if (endpoint.ChangeKinds == null || endpoint.ChangeKinds.Count == 0) {
            return "-";
        }

        return string.Join(", ", endpoint.ChangeKinds);
    }

    private static string NormalizeChainSource(string? source) {
        if (string.IsNullOrWhiteSpace(source)) {
            return "-";
        }

        if (source.Equals("unknown", StringComparison.OrdinalIgnoreCase)) {
            return "-";
        }

        return source;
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

