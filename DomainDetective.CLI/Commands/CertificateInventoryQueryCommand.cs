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
/// Settings for <see cref="CertificateInventoryQueryCommand"/>.
/// </summary>
internal sealed class CertificateInventoryQuerySettings {
    /// <summary>Certificate monitor cache directory (defaults to system temp path).</summary>
    public string? CacheDirectory { get; set; }

    /// <summary>Only include snapshots captured since this UTC timestamp.</summary>
    public DateTime? SinceUtc { get; set; }

    /// <summary>Only include snapshots captured up to this UTC timestamp.</summary>
    public DateTime? UntilUtc { get; set; }

    /// <summary>Host substring filter.</summary>
    public string? HostContains { get; set; }

    /// <summary>Certificate subject substring filter.</summary>
    public string? SubjectContains { get; set; }

    /// <summary>Subject alternative name substring filter.</summary>
    public string? SanContains { get; set; }

    /// <summary>Service equality filter (for example HTTPS, HTTPS-Alt, Custom TLS).</summary>
    public string? ServiceEquals { get; set; }

    /// <summary>Issuer substring filter.</summary>
    public string? IssuerContains { get; set; }

    /// <summary>Leaf authority family exact-match filter (for example DigiCert, LetsEncrypt).</summary>
    public string? AuthorityFamilyEquals { get; set; }

    /// <summary>Root issuer/subject substring filter.</summary>
    public string? RootContains { get; set; }

    /// <summary>Root authority family exact-match filter (for example DigiCert, LetsEncrypt).</summary>
    public string? RootAuthorityFamilyEquals { get; set; }

    /// <summary>CT source substring filter (for example crt.sh, shodan, censys).</summary>
    public string? CtSourceContains { get; set; }

    /// <summary>CT template/configuration error substring filter.</summary>
    public string? CtTemplateErrorContains { get; set; }

    /// <summary>Certificate chain source substring filter (for example tls-handshake).</summary>
    public string? ChainSourceContains { get; set; }

    /// <summary>Leaf certificate thumbprint exact-match filter.</summary>
    public string? ThumbprintEquals { get; set; }

    /// <summary>Root certificate thumbprint exact-match filter.</summary>
    public string? RootThumbprintEquals { get; set; }

    /// <summary>Leaf certificate serial-number exact-match filter (hex string expected).</summary>
    public string? SerialNumberEquals { get; set; }

    /// <summary>Only include certificates from recognized public CAs.</summary>
    public bool KnownCaOnly { get; set; }

    /// <summary>Only include certificates from unrecognized or private CAs.</summary>
    public bool UnknownCaOnly { get; set; }

    /// <summary>Only include certificates chaining to recognized public root CAs.</summary>
    public bool KnownRootCaOnly { get; set; }

    /// <summary>Only include certificates chaining to unrecognized or private root CAs.</summary>
    public bool UnknownRootCaOnly { get; set; }

    /// <summary>Only include entries where certificate validation succeeded.</summary>
    public bool ValidOnly { get; set; }

    /// <summary>Only include entries where certificate validation failed.</summary>
    public bool InvalidOnly { get; set; }

    /// <summary>Only include expired certificates.</summary>
    public bool ExpiredOnly { get; set; }

    /// <summary>Only include entries with incomplete chains.</summary>
    public bool ChainIncompleteOnly { get; set; }

    /// <summary>Only include entries with complete certificate chains.</summary>
    public bool ChainCompleteOnly { get; set; }

    /// <summary>Only include entries where hostname validation failed.</summary>
    public bool HostnameMismatchOnly { get; set; }

    /// <summary>Only include entries where hostname validation succeeded.</summary>
    public bool HostnameMatchOnly { get; set; }

    /// <summary>Only include self-signed certificates.</summary>
    public bool SelfSignedOnly { get; set; }

    /// <summary>Only include certificates that are not self-signed.</summary>
    public bool NotSelfSignedOnly { get; set; }

    /// <summary>Only include unreachable endpoints.</summary>
    public bool UnreachableOnly { get; set; }

    /// <summary>Only include reachable endpoints.</summary>
    public bool ReachableOnly { get; set; }

    /// <summary>Only include certificates observed in CT logs.</summary>
    public bool CtOnly { get; set; }

    /// <summary>Only include certificates not observed in CT logs.</summary>
    public bool CtMissingOnly { get; set; }

    /// <summary>Only include certificates that allow server authentication EKU.</summary>
    public bool ServerAuthOnly { get; set; }

    /// <summary>Only include certificates that do not allow server authentication EKU.</summary>
    public bool NoServerAuthOnly { get; set; }

    /// <summary>Only include certificates that allow client authentication EKU.</summary>
    public bool ClientAuthOnly { get; set; }

    /// <summary>Only include certificates that do not allow client authentication EKU.</summary>
    public bool NoClientAuthOnly { get; set; }

    /// <summary>Only include certificates that allow secure email EKU.</summary>
    public bool SecureEmailOnly { get; set; }

    /// <summary>Only include certificates that do not allow secure email EKU.</summary>
    public bool NoSecureEmailOnly { get; set; }

    /// <summary>Only include certificates that use weak keys.</summary>
    public bool WeakKeyOnly { get; set; }

    /// <summary>Only include certificates signed with SHA-1.</summary>
    public bool Sha1SignatureOnly { get; set; }

    /// <summary>Only include certificates that are not yet valid (NotBeforeUtc is in the future).</summary>
    public bool NotYetValidOnly { get; set; }

    /// <summary>Only include certificates expiring within this many days.</summary>
    public int? ExpiringWithinDays { get; set; }

    /// <summary>Authentication profile exact-match filter (for example ServerAuthOnly, ClientAuthOnly, MixedOrCustom).</summary>
    public string? AuthenticationProfileEquals { get; set; }

    /// <summary>Only evaluate the latest observed entry per endpoint (host+port) in the selected snapshot window.</summary>
    public bool LatestOnly { get; set; }

    /// <summary>Maximum number of results returned.</summary>
    public int MaxResults { get; set; } = 200;

    /// <summary>Output JSON instead of tables.</summary>
    public bool Json { get; set; }

    /// <summary>Optional CSV output path for matched query entries.</summary>
    public string? CsvPath { get; set; }

    /// <summary>Optional NDJSON output path for matched query entries (one JSON object per line).</summary>
    public string? NdjsonPath { get; set; }

    /// <summary>Show matched-entry breakdown tables (service/issuer/auth/chain/CT) for table output (ignored with --json).</summary>
    public bool ShowBreakdown { get; set; }
}

/// <summary>
/// Queries persisted certificate inventory entries using filters.
/// </summary>
internal sealed class CertificateInventoryQueryCommand {
    [RequiresUnreferencedCode("Calls System.Text.Json.JsonSerializer.Serialize<TValue>(TValue, JsonSerializerOptions)")]
    [RequiresDynamicCode("Calls System.Text.Json.JsonSerializer.Serialize<TValue>(TValue, JsonSerializerOptions)")]
    public Task<int> ExecuteAsync(CertificateInventoryQuerySettings settings, CancellationToken cancellationToken) {
        if (settings == null) {
            throw new ArgumentNullException(nameof(settings));
        }

        if (settings.MaxResults < 0) {
            CliOutput.Error("--max-results must be 0 or greater.");
            return Task.FromResult(ExitCode.Usage);
        }
        if (settings.KnownCaOnly && settings.UnknownCaOnly) {
            CliOutput.Error("--known-ca-only cannot be combined with --unknown-ca-only.");
            return Task.FromResult(ExitCode.Usage);
        }
        if (settings.KnownRootCaOnly && settings.UnknownRootCaOnly) {
            CliOutput.Error("--known-root-ca-only cannot be combined with --unknown-root-ca-only.");
            return Task.FromResult(ExitCode.Usage);
        }
        if (settings.ValidOnly && settings.InvalidOnly) {
            CliOutput.Error("--valid-only cannot be combined with --invalid-only.");
            return Task.FromResult(ExitCode.Usage);
        }
        if (settings.ChainIncompleteOnly && settings.ChainCompleteOnly) {
            CliOutput.Error("--chain-incomplete-only cannot be combined with --chain-complete-only.");
            return Task.FromResult(ExitCode.Usage);
        }
        if (settings.HostnameMismatchOnly && settings.HostnameMatchOnly) {
            CliOutput.Error("--hostname-mismatch-only cannot be combined with --hostname-match-only.");
            return Task.FromResult(ExitCode.Usage);
        }
        if (settings.SelfSignedOnly && settings.NotSelfSignedOnly) {
            CliOutput.Error("--self-signed-only cannot be combined with --not-self-signed-only.");
            return Task.FromResult(ExitCode.Usage);
        }
        if (settings.UnreachableOnly && settings.ReachableOnly) {
            CliOutput.Error("--unreachable-only cannot be combined with --reachable-only.");
            return Task.FromResult(ExitCode.Usage);
        }
        if (settings.CtOnly && settings.CtMissingOnly) {
            CliOutput.Error("--ct-only cannot be combined with --ct-missing-only.");
            return Task.FromResult(ExitCode.Usage);
        }
        if (settings.ServerAuthOnly && settings.NoServerAuthOnly) {
            CliOutput.Error("--server-auth-only cannot be combined with --no-server-auth-only.");
            return Task.FromResult(ExitCode.Usage);
        }
        if (settings.ClientAuthOnly && settings.NoClientAuthOnly) {
            CliOutput.Error("--client-auth-only cannot be combined with --no-client-auth-only.");
            return Task.FromResult(ExitCode.Usage);
        }
        if (settings.SecureEmailOnly && settings.NoSecureEmailOnly) {
            CliOutput.Error("--secure-email-only cannot be combined with --no-secure-email-only.");
            return Task.FromResult(ExitCode.Usage);
        }
        if (settings.ExpiringWithinDays.HasValue && settings.ExpiringWithinDays.Value < 0) {
            CliOutput.Error("--expiring-within-days must be 0 or greater.");
            return Task.FromResult(ExitCode.Usage);
        }
        if (settings.ExpiredOnly && settings.ExpiringWithinDays.HasValue) {
            CliOutput.Error("--expired-only cannot be combined with --expiring-within-days.");
            return Task.FromResult(ExitCode.Usage);
        }
        if (settings.ExpiredOnly && settings.NotYetValidOnly) {
            CliOutput.Error("--expired-only cannot be combined with --not-yet-valid-only.");
            return Task.FromResult(ExitCode.Usage);
        }
        if (settings.ValidOnly && settings.NotYetValidOnly) {
            CliOutput.Error("--valid-only cannot be combined with --not-yet-valid-only.");
            return Task.FromResult(ExitCode.Usage);
        }

        var cacheDirectory = CertificateInventoryCommandHelpers.ResolveCacheDirectory(settings.CacheDirectory);
        var monitor = new CertificateMonitor {
            CacheDirectory = cacheDirectory,
            PersistInventorySnapshots = false
        };

        var query = new CertificateInventoryQuery {
            SinceUtc = CertificateInventoryCommandHelpers.ToUtc(settings.SinceUtc),
            UntilUtc = CertificateInventoryCommandHelpers.ToUtc(settings.UntilUtc),
            HostContains = settings.HostContains,
            SubjectContains = settings.SubjectContains,
            SanContains = settings.SanContains,
            ServiceEquals = settings.ServiceEquals,
            IssuerContains = settings.IssuerContains,
            AuthorityFamilyEquals = settings.AuthorityFamilyEquals,
            RootContains = settings.RootContains,
            RootAuthorityFamilyEquals = settings.RootAuthorityFamilyEquals,
            CtSourceContains = settings.CtSourceContains,
            CtTemplateErrorContains = settings.CtTemplateErrorContains,
            ChainSourceContains = settings.ChainSourceContains,
            ThumbprintEquals = settings.ThumbprintEquals,
            RootThumbprintEquals = settings.RootThumbprintEquals,
            SerialNumberEquals = settings.SerialNumberEquals,
            KnownAuthorityOnly = settings.KnownCaOnly ? true : settings.UnknownCaOnly ? false : null,
            KnownRootAuthorityOnly = settings.KnownRootCaOnly ? true : settings.UnknownRootCaOnly ? false : null,
            ValidOnly = settings.ValidOnly ? true : settings.InvalidOnly ? false : null,
            ExpiredOnly = settings.ExpiredOnly ? true : null,
            ChainCompleteOnly = settings.ChainIncompleteOnly ? false : settings.ChainCompleteOnly ? true : null,
            HostnameMatchOnly = settings.HostnameMismatchOnly ? false : settings.HostnameMatchOnly ? true : null,
            SelfSignedOnly = settings.SelfSignedOnly ? true : settings.NotSelfSignedOnly ? false : null,
            ReachableOnly = settings.UnreachableOnly ? false : settings.ReachableOnly ? true : null,
            PresentInCtOnly = settings.CtOnly ? true : settings.CtMissingOnly ? false : null,
            AllowsServerAuthOnly = settings.ServerAuthOnly ? true : settings.NoServerAuthOnly ? false : null,
            AllowsClientAuthOnly = settings.ClientAuthOnly ? true : settings.NoClientAuthOnly ? false : null,
            AllowsSecureEmailOnly = settings.SecureEmailOnly ? true : settings.NoSecureEmailOnly ? false : null,
            WeakKeyOnly = settings.WeakKeyOnly ? true : null,
            Sha1SignatureOnly = settings.Sha1SignatureOnly ? true : null,
            NotYetValidOnly = settings.NotYetValidOnly ? true : null,
            ExpiringWithinDays = settings.ExpiringWithinDays,
            AuthenticationProfileEquals = settings.AuthenticationProfileEquals,
            LatestPerEndpointOnly = settings.LatestOnly,
            MaxResults = settings.MaxResults
        };
        var result = monitor.QueryInventoryEntries(query);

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
            var json = JsonSerializer.Serialize(result, JsonOptions.Default);
            Console.WriteLine(json);
            return Task.FromResult(0);
        }

        var summary = new KeyValueList();
        if (result.SkippedSnapshotCountByUntilUtc > 0) {
            summary.Value("Loaded Snapshots", result.LoadedSnapshotCount.ToString());
            summary.Value("Skipped by UntilUtc", result.SkippedSnapshotCountByUntilUtc.ToString());
        }
        summary.Value("Scanned Snapshots", result.ScannedSnapshotCount.ToString());
        summary.Value("Scanned Entries", result.ScannedEntryCount.ToString());
        if (settings.LatestOnly) {
            summary.Value("Latest Per Endpoint", "Yes");
            summary.Value("Skipped Older Endpoint Entries", result.SkippedByLatestPerEndpointCount.ToString());
        }
        summary.Value("Evaluated Entries", result.EvaluatedEntryCount.ToString());
        if (result.ExcludedByFiltersCount > 0) {
            summary.Value("Excluded by Filters", result.ExcludedByFiltersCount.ToString());
        }
        summary.Value("Matched Entries", result.MatchedEntryCount.ToString());
        summary.Value("Matched Unique Endpoints", result.MatchedUniqueEndpointCount.ToString());
        summary.Value("Returned Entries", result.Entries.Count.ToString());
        summary.Value("Truncated", result.Truncated ? "Yes" : "No");
        if (result.EntriesTruncatedByMaxResults > 0) {
            summary.Value("Truncated by Max Results", result.EntriesTruncatedByMaxResults.ToString());
        }
        CliOutput.WriteSummary("Certificate query", summary);

        if (result.Entries.Count == 0) {
            CliOutput.Warning("No inventory entries matched the query.");
            return Task.FromResult(0);
        }

        var rows = new Table();
        rows.Title = "Certificate Inventory Query";
        rows.Column("Captured");
        rows.Column("Host");
        rows.Column("Port");
        rows.Column("Service");
        rows.Column("Issuer");
        rows.Column("Root");
        rows.Column("Expires");
        rows.Column("Known CA");
        rows.Column("Valid");
        rows.Column("Chain");
        rows.Column("Auth");
        foreach (var observed in result.Entries.OrderByDescending(x => x.CapturedAtUtc)) {
            var entry = observed.Entry;
            var host = entry.ResolvedHost ?? entry.Host;
            var issuer = entry.CertificateIssuerNormalized ?? entry.CertificateIssuerOrganization ?? entry.CertificateIssuer ?? "-";
            var root = entry.CertificateRootIssuerNormalized ?? entry.CertificateRootIssuerOrganization ?? entry.CertificateRootIssuer ?? entry.CertificateRootSubject ?? "-";
            var expires = entry.NotAfterUtc?.UtcDateTime.ToString("yyyy-MM-dd") ?? "-";
            var authFlags = BuildAuthFlags(entry);
            rows.PlainRow(
                observed.CapturedAtUtc.UtcDateTime.ToString("yyyy-MM-dd HH:mm:ss"),
                host,
                entry.Port.ToString(),
                entry.Service ?? "-",
                issuer,
                root,
                expires,
                entry.IsKnownCertificateAuthority ? "Yes" : "No",
                entry.Valid ? "Yes" : "No",
                entry.ChainComplete ? "Complete" : "Incomplete",
                authFlags);
        }
        Terminal.Write(rows);
        if (settings.ShowBreakdown) {
            RenderCountTable("Matched Services", result.MatchedServiceCounts);
            RenderCountTable("Matched Issuers", result.MatchedIssuerCounts);
            RenderCountTable("Matched Root Issuers", result.MatchedRootIssuerCounts);
            RenderCountTable("Matched Auth Profiles", result.MatchedAuthenticationProfileCounts);
            RenderCountTable("Matched Chain Sources", result.MatchedChainSourceCounts);
            RenderCountTable("Matched CT Sources", result.MatchedCtSourceCounts);
            RenderCountTable("Matched CT Template Errors", result.MatchedCtTemplateErrorCounts);
        }
        return Task.FromResult(0);
    }

    private static string BuildAuthFlags(CertificateInventoryEntry entry) {
        var flags = string.Empty;
        if (entry.AllowsServerAuthentication) {
            flags += "S";
        }
        if (entry.AllowsClientAuthentication) {
            flags += "C";
        }
        if (entry.AllowsSecureEmail) {
            flags += "E";
        }

        return flags.Length == 0 ? "-" : flags;
    }

    private static void WriteCsv(CertificateInventoryQueryResult result, string path) {
        var fullPath = Path.GetFullPath(path);
        var directory = Path.GetDirectoryName(fullPath);
        if (!string.IsNullOrWhiteSpace(directory)) {
            Directory.CreateDirectory(directory);
        }

        var sb = new StringBuilder();
        sb.AppendLine("CapturedAtUtc,Host,ResolvedHost,Port,Service,Url,Scheme,Subject,Issuer,RootIssuer,AuthorityFamily,RootAuthorityFamily,NotBeforeUtc,NotAfterUtc,DaysToExpire,IsKnownCertificateAuthority,IsKnownRootCertificateAuthority,Valid,Expired,ChainComplete,CertificateChainLength,CertificateIntermediateCount,HostnameMatch,IsReachable,IsSelfSigned,PresentInCtLogs,Protocol,KeyAlgorithm,KeySize,WeakKey,Sha1Signature,RsaPssSignature,AllowsServerAuthentication,AllowsClientAuthentication,AllowsSecureEmail,AuthenticationProfile,CertificateThumbprint,CertificateRootThumbprint,CertificateSerialNumber,CertificateChainSource,CertificateChainSources,CtDiscoverySources,CtTemplateFormatErrors,SubjectAlternativeNames");
        foreach (var observed in result.Entries.OrderByDescending(x => x.CapturedAtUtc)) {
            var entry = observed.Entry;
            sb.Append(CertificateInventoryCommandHelpers.EscapeCsv(observed.CapturedAtUtc.UtcDateTime.ToString("O")));
            sb.Append(',');
            sb.Append(CertificateInventoryCommandHelpers.EscapeCsv(entry.Host));
            sb.Append(',');
            sb.Append(CertificateInventoryCommandHelpers.EscapeCsv(entry.ResolvedHost));
            sb.Append(',');
            sb.Append(entry.Port);
            sb.Append(',');
            sb.Append(CertificateInventoryCommandHelpers.EscapeCsv(entry.Service));
            sb.Append(',');
            sb.Append(CertificateInventoryCommandHelpers.EscapeCsv(entry.Url));
            sb.Append(',');
            sb.Append(CertificateInventoryCommandHelpers.EscapeCsv(entry.Scheme));
            sb.Append(',');
            sb.Append(CertificateInventoryCommandHelpers.EscapeCsv(entry.CertificateSubject));
            sb.Append(',');
            sb.Append(CertificateInventoryCommandHelpers.EscapeCsv(entry.CertificateIssuer));
            sb.Append(',');
            sb.Append(CertificateInventoryCommandHelpers.EscapeCsv(entry.CertificateRootIssuer));
            sb.Append(',');
            sb.Append(CertificateInventoryCommandHelpers.EscapeCsv(entry.CertificateAuthorityFamily));
            sb.Append(',');
            sb.Append(CertificateInventoryCommandHelpers.EscapeCsv(entry.CertificateRootAuthorityFamily));
            sb.Append(',');
            sb.Append(CertificateInventoryCommandHelpers.EscapeCsv(entry.NotBeforeUtc?.UtcDateTime.ToString("O") ?? string.Empty));
            sb.Append(',');
            sb.Append(CertificateInventoryCommandHelpers.EscapeCsv(entry.NotAfterUtc?.UtcDateTime.ToString("O") ?? string.Empty));
            sb.Append(',');
            sb.Append(entry.DaysToExpire);
            sb.Append(',');
            sb.Append(entry.IsKnownCertificateAuthority ? "true" : "false");
            sb.Append(',');
            sb.Append(entry.IsKnownRootCertificateAuthority ? "true" : "false");
            sb.Append(',');
            sb.Append(entry.Valid ? "true" : "false");
            sb.Append(',');
            sb.Append(entry.Expired ? "true" : "false");
            sb.Append(',');
            sb.Append(entry.ChainComplete ? "true" : "false");
            sb.Append(',');
            sb.Append(entry.CertificateChainLength);
            sb.Append(',');
            sb.Append(entry.CertificateIntermediateCount);
            sb.Append(',');
            sb.Append(entry.HostnameMatch ? "true" : "false");
            sb.Append(',');
            sb.Append(entry.IsReachable ? "true" : "false");
            sb.Append(',');
            sb.Append(entry.IsSelfSigned ? "true" : "false");
            sb.Append(',');
            sb.Append(entry.PresentInCtLogs ? "true" : "false");
            sb.Append(',');
            sb.Append(CertificateInventoryCommandHelpers.EscapeCsv(entry.Protocol));
            sb.Append(',');
            sb.Append(CertificateInventoryCommandHelpers.EscapeCsv(entry.KeyAlgorithm));
            sb.Append(',');
            sb.Append(entry.KeySize);
            sb.Append(',');
            sb.Append(entry.WeakKey ? "true" : "false");
            sb.Append(',');
            sb.Append(entry.Sha1Signature ? "true" : "false");
            sb.Append(',');
            sb.Append(entry.RsaPssSignature ? "true" : "false");
            sb.Append(',');
            sb.Append(entry.AllowsServerAuthentication ? "true" : "false");
            sb.Append(',');
            sb.Append(entry.AllowsClientAuthentication ? "true" : "false");
            sb.Append(',');
            sb.Append(entry.AllowsSecureEmail ? "true" : "false");
            sb.Append(',');
            sb.Append(CertificateInventoryCommandHelpers.EscapeCsv(entry.AuthenticationProfile));
            sb.Append(',');
            sb.Append(CertificateInventoryCommandHelpers.EscapeCsv(entry.CertificateThumbprint));
            sb.Append(',');
            sb.Append(CertificateInventoryCommandHelpers.EscapeCsv(entry.CertificateRootThumbprint));
            sb.Append(',');
            sb.Append(CertificateInventoryCommandHelpers.EscapeCsv(entry.CertificateSerialNumber));
            sb.Append(',');
            sb.Append(CertificateInventoryCommandHelpers.EscapeCsv(entry.CertificateChainSource));
            sb.Append(',');
            sb.Append(CertificateInventoryCommandHelpers.EscapeCsv(string.Join("|", entry.CertificateChainSources)));
            sb.Append(',');
            sb.Append(CertificateInventoryCommandHelpers.EscapeCsv(string.Join("|", entry.CtDiscoverySources ?? Array.Empty<string>())));
            sb.Append(',');
            sb.Append(CertificateInventoryCommandHelpers.EscapeCsv(string.Join("|", entry.CtTemplateFormatErrors ?? Array.Empty<string>())));
            sb.Append(',');
            sb.Append(CertificateInventoryCommandHelpers.EscapeCsv(string.Join("|", entry.SubjectAlternativeNames)));
            sb.AppendLine();
        }

        CertificateInventoryCommandHelpers.WriteUtf8Text(fullPath, sb.ToString());
    }

    private static void WriteNdjson(CertificateInventoryQueryResult result, string path) {
        var fullPath = Path.GetFullPath(path);
        var directory = Path.GetDirectoryName(fullPath);
        if (!string.IsNullOrWhiteSpace(directory)) {
            Directory.CreateDirectory(directory);
        }

        var sb = new StringBuilder();
        foreach (var observed in result.Entries.OrderByDescending(x => x.CapturedAtUtc)) {
            sb.AppendLine(CertificateInventoryCommandHelpers.SerializeJsonLine(observed));
        }

        CertificateInventoryCommandHelpers.WriteUtf8Text(fullPath, sb.ToString());
    }

    private static void RenderCountTable(string title, Dictionary<string, int> counters) {
        if (counters.Count == 0) {
            return;
        }

        var table = new Table();
        var suffix = counters.Count > 20 ? $" (Top 20 of {counters.Count})" : string.Empty;
        table.Title = $"{title}{suffix}";
        table.Column("Name");
        table.Column("Count");
        foreach (var kv in counters.OrderByDescending(x => x.Value).ThenBy(x => x.Key, StringComparer.OrdinalIgnoreCase).Take(20)) {
            table.PlainRow(kv.Key, kv.Value.ToString());
        }
        Terminal.Write(table);
    }

}

