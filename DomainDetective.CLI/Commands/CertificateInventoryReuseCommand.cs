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
/// Settings for <see cref="CertificateInventoryReuseCommand"/>.
/// </summary>
internal sealed class CertificateInventoryReuseSettings {
    /// <summary>Certificate monitor cache directory (defaults to system temp path).</summary>
    public string? CacheDirectory { get; set; }

    /// <summary>Only include snapshots captured since this UTC timestamp.</summary>
    public DateTime? SinceUtc { get; set; }

    /// <summary>Include certificates assigned to only one endpoint.</summary>
    public bool IncludeSingletons { get; set; }

    /// <summary>Minimum endpoint count required per certificate row.</summary>
    public int MinEndpoints { get; set; } = 2;

    /// <summary>Maximum certificate rows returned.</summary>
    public int MaxCertificates { get; set; } = 300;

    /// <summary>Maximum endpoint references returned per certificate row.</summary>
    public int MaxEndpointsPerCertificate { get; set; } = 30;

    /// <summary>Output JSON instead of tables.</summary>
    public bool Json { get; set; }

    /// <summary>Optional CSV output path for certificate reuse rows.</summary>
    public string? CsvPath { get; set; }

    /// <summary>Optional NDJSON output path for certificate reuse rows (one JSON object per line).</summary>
    public string? NdjsonPath { get; set; }
}

/// <summary>
/// Displays certificate-to-endpoint assignment and reuse mapping from persisted snapshots.
/// </summary>
internal sealed class CertificateInventoryReuseCommand {
    [RequiresUnreferencedCode("Calls System.Text.Json.JsonSerializer.Serialize<TValue>(TValue, JsonSerializerOptions)")]
    [RequiresDynamicCode("Calls System.Text.Json.JsonSerializer.Serialize<TValue>(TValue, JsonSerializerOptions)")]
    public Task<int> ExecuteAsync(CertificateInventoryReuseSettings settings, CancellationToken cancellationToken) {
        if (settings == null) {
            throw new ArgumentNullException(nameof(settings));
        }

        if (settings.MinEndpoints < 1) {
            CliOutput.Error("--min-endpoints must be 1 or greater.");
            return Task.FromResult(ExitCode.Usage);
        }
        if (settings.MaxCertificates < 0) {
            CliOutput.Error("--max-certificates must be 0 or greater.");
            return Task.FromResult(ExitCode.Usage);
        }
        if (settings.MaxEndpointsPerCertificate < 0) {
            CliOutput.Error("--max-endpoints-per-certificate must be 0 or greater.");
            return Task.FromResult(ExitCode.Usage);
        }

        var cacheDirectory = CertificateInventoryCommandHelpers.ResolveCacheDirectory(settings.CacheDirectory);
        var monitor = new CertificateMonitor {
            CacheDirectory = cacheDirectory,
            PersistInventorySnapshots = false
        };

        var reuse = monitor.BuildInventoryReuse(
            sinceUtc: CertificateInventoryCommandHelpers.ToUtc(settings.SinceUtc),
            includeSingleEndpointCertificates: settings.IncludeSingletons,
            minEndpointCount: settings.MinEndpoints,
            maxCertificates: settings.MaxCertificates,
            maxEndpointsPerCertificate: settings.MaxEndpointsPerCertificate);

        if (!string.IsNullOrWhiteSpace(settings.CsvPath)) {
            try {
                WriteCsv(reuse, settings.CsvPath!);
                CliOutput.Note($"CSV written: {settings.CsvPath}");
            } catch (Exception ex) {
                CliOutput.Error($"Failed to write CSV: {ex.Message}");
                return Task.FromResult(1);
            }
        }

        if (!string.IsNullOrWhiteSpace(settings.NdjsonPath)) {
            try {
                WriteNdjson(reuse, settings.NdjsonPath!);
                CliOutput.Note($"NDJSON written: {settings.NdjsonPath}");
            } catch (Exception ex) {
                CliOutput.Error($"Failed to write NDJSON: {ex.Message}");
                return Task.FromResult(1);
            }
        }

        if (settings.Json) {
            Console.WriteLine(JsonSerializer.Serialize(reuse, JsonOptions.Default));
            return Task.FromResult(0);
        }

        if (reuse.SnapshotCount == 0) {
            CliOutput.Warning($"No inventory snapshots found in: {cacheDirectory}");
            return Task.FromResult(0);
        }

        var summary = new KeyValueList();
        summary.Value("Snapshots", reuse.SnapshotCount.ToString());
        summary.Value("Endpoints (Latest)", reuse.EndpointCount.ToString());
        summary.Value("Certificates (Latest)", reuse.CertificateCount.ToString());
        summary.Value("Multi-Endpoint Certs", reuse.MultiEndpointCertificateCount.ToString());
        summary.Value("Cross-Service Certs", reuse.CrossServiceCertificateCount.ToString());
        summary.Value("Wildcard Certs", reuse.WildcardCertificateCount.ToString());
        summary.Value("Returned Rows", reuse.Certificates.Count.ToString());
        CliOutput.WriteSummary("Certificate reuse", summary);

        if (reuse.Certificates.Count == 0) {
            CliOutput.Warning("No certificate reuse rows to display.");
            return Task.FromResult(0);
        }

        var rows = new Table();
        rows.Title = "Certificate Reuse";
        rows.Column("Subject");
        rows.Column("Issuer");
        rows.Column("Endpoints");
        rows.Column("Services");
        rows.Column("Ports");
        rows.Column("Expiry");
        rows.Column("Flags");
        rows.Column("Sample Endpoints");
        foreach (var certificate in reuse.Certificates
                     .OrderByDescending(x => x.EndpointCount)
                     .ThenBy(x => x.Subject, StringComparer.OrdinalIgnoreCase)) {
            var expiry = certificate.NotAfterUtc?.UtcDateTime.ToString("yyyy-MM-dd") ?? "-";
            var flags = BuildFlags(certificate);
            var sampleEndpoints = certificate.Endpoints.Count == 0
                ? "-"
                : string.Join(", ", certificate.Endpoints.Select(x => $"{x.Host}:{x.Port}"));
            rows.PlainRow(
                string.IsNullOrWhiteSpace(certificate.Subject) ? "-" : certificate.Subject,
                certificate.Issuer,
                certificate.EndpointCount.ToString(),
                certificate.DistinctServiceCount.ToString(),
                certificate.DistinctPortCount.ToString(),
                expiry,
                flags,
                sampleEndpoints);
        }
        Terminal.Write(rows);

        return Task.FromResult(0);
    }

    private static void WriteCsv(CertificateInventoryReuseSummary reuse, string path) {
        var fullPath = Path.GetFullPath(path);
        var directory = Path.GetDirectoryName(fullPath);
        if (!string.IsNullOrWhiteSpace(directory)) {
            Directory.CreateDirectory(directory);
        }

        var sb = new StringBuilder();
        sb.AppendLine("CertificateId,Thumbprint,Subject,Issuer,RootIssuer,NotAfterUtc,IsKnownCertificateAuthority,HasWildcardSan,AllowsServerAuthentication,AllowsClientAuthentication,EndpointCount,DistinctServiceCount,DistinctPortCount,Endpoints");
        foreach (var certificate in reuse.Certificates) {
            sb.Append(CertificateInventoryCommandHelpers.EscapeCsv(certificate.CertificateId));
            sb.Append(',');
            sb.Append(CertificateInventoryCommandHelpers.EscapeCsv(certificate.Thumbprint));
            sb.Append(',');
            sb.Append(CertificateInventoryCommandHelpers.EscapeCsv(certificate.Subject));
            sb.Append(',');
            sb.Append(CertificateInventoryCommandHelpers.EscapeCsv(certificate.Issuer));
            sb.Append(',');
            sb.Append(CertificateInventoryCommandHelpers.EscapeCsv(certificate.RootIssuer));
            sb.Append(',');
            sb.Append(CertificateInventoryCommandHelpers.EscapeCsv(certificate.NotAfterUtc?.UtcDateTime.ToString("O") ?? string.Empty));
            sb.Append(',');
            sb.Append(certificate.IsKnownCertificateAuthority ? "true" : "false");
            sb.Append(',');
            sb.Append(certificate.HasWildcardSan ? "true" : "false");
            sb.Append(',');
            sb.Append(certificate.AllowsServerAuthentication ? "true" : "false");
            sb.Append(',');
            sb.Append(certificate.AllowsClientAuthentication ? "true" : "false");
            sb.Append(',');
            sb.Append(certificate.EndpointCount);
            sb.Append(',');
            sb.Append(certificate.DistinctServiceCount);
            sb.Append(',');
            sb.Append(certificate.DistinctPortCount);
            sb.Append(',');
            sb.Append(CertificateInventoryCommandHelpers.EscapeCsv(string.Join("|", certificate.Endpoints.Select(endpoint =>
                $"{endpoint.Host}:{endpoint.Port}:{endpoint.Service}:{endpoint.LastObservedUtc.UtcDateTime:O}"))));
            sb.AppendLine();
        }

        CertificateInventoryCommandHelpers.WriteUtf8Text(fullPath, sb.ToString());
    }

    private static void WriteNdjson(CertificateInventoryReuseSummary reuse, string path) {
        var fullPath = Path.GetFullPath(path);
        var directory = Path.GetDirectoryName(fullPath);
        if (!string.IsNullOrWhiteSpace(directory)) {
            Directory.CreateDirectory(directory);
        }

        var sb = new StringBuilder();
        foreach (var certificate in reuse.Certificates) {
            sb.AppendLine(CertificateInventoryCommandHelpers.SerializeJsonLine(certificate));
        }

        CertificateInventoryCommandHelpers.WriteUtf8Text(fullPath, sb.ToString());
    }

    private static string BuildFlags(CertificateInventoryCertificateReuse certificate) {
        var flags = string.Empty;
        if (certificate.HasWildcardSan) {
            flags += "W";
        }
        if (certificate.IsKnownCertificateAuthority) {
            flags += "K";
        }
        if (certificate.AllowsServerAuthentication) {
            flags += "S";
        }
        if (certificate.AllowsClientAuthentication) {
            flags += "C";
        }
        return flags.Length == 0 ? "-" : flags;
    }

}

