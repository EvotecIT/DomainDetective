using DomainDetective.CLI;
using DomainDetective.Helpers;
using DomainDetective.TimeSeries;
using DomainDetective.TimeSeries.DmarcAggregate;
using System;
using System.Diagnostics.CodeAnalysis;
using System.Text.Json;
using System.Threading.Tasks;

namespace DomainDetective.CLI.Commands;

/// <summary>
/// Settings for <see cref="ImportDmarcAggregateSnapshotCommand"/>.
/// </summary>
internal sealed class ImportDmarcAggregateSnapshotSettings {
    /// <summary>Path to a report file/folder/wildcard (XML/GZ/ZIP). If omitted, IMAP mode is used.</summary>
    public string? Path { get; set; }

    /// <summary>Root directory for snapshot storage.</summary>
    public string StorePath { get; set; } = string.Empty;

    /// <summary>Disable in-run deduplication (by report-id/date-range/org/domain).</summary>
    public bool NoDeduplicate { get; set; }

    /// <summary>Output JSON instead of a console summary.</summary>
    public bool Json { get; set; }

    // IMAP mode
    /// <summary>IMAP host used for mailbox ingestion.</summary>
    public string? ImapHost { get; set; }

    /// <summary>IMAP port (default 993).</summary>
    public int ImapPort { get; set; } = 993;

    /// <summary>Disable SSL/TLS for IMAP connection.</summary>
    public bool ImapNoSsl { get; set; }

    /// <summary>IMAP username.</summary>
    public string? ImapUser { get; set; }

    /// <summary>IMAP password (deprecated; prefer --imap-password-env or prompt).</summary>
    public string? ImapPassword { get; set; }

    /// <summary>Environment variable name containing IMAP password.</summary>
    public string? ImapPasswordEnv { get; set; }

    /// <summary>Mailbox folder name (default INBOX).</summary>
    public string Mailbox { get; set; } = "INBOX";

    /// <summary>Only scan messages with a subject containing this string (IMAP mode).</summary>
    public string? ImapSubjectContains { get; set; }

    /// <summary>Only fetch messages delivered since this UTC date/time.</summary>
    public DateTime? SinceUtc { get; set; }

    /// <summary>Maximum number of messages to scan (default 500).</summary>
    public int MaxMessages { get; set; } = 500;

    /// <summary>Maximum attachment size to decode in MB (0 for unlimited).</summary>
    public int MaxAttachmentMb { get; set; } = 50;

    /// <summary>Maximum raw IMAP message size in MB before MIME parsing (0 for unlimited).</summary>
    public int MaxMessageMb { get; set; } = 100;

    /// <summary>Maximum expanded report size in MB for file and IMAP imports (0 for unlimited).</summary>
    public int MaxUncompressedMb { get; set; } = 50;

    /// <summary>Include seen messages (default scans only unseen).</summary>
    public bool IncludeSeen { get; set; }
}

/// <summary>
/// Imports DMARC aggregate reports into a time-series store.
/// </summary>
internal sealed class ImportDmarcAggregateSnapshotCommand {
    [RequiresUnreferencedCode("Calls System.Text.Json.JsonSerializer.Serialize<TValue>(TValue, JsonSerializerOptions)")]
    [RequiresDynamicCode("Calls System.Text.Json.JsonSerializer.Serialize<TValue>(TValue, JsonSerializerOptions)")]
    public async Task<int> ExecuteAsync(ImportDmarcAggregateSnapshotSettings settings, CancellationToken cancellationToken) {
        if (settings == null) {
            throw new ArgumentNullException(nameof(settings));
        }

        if (string.IsNullOrWhiteSpace(settings.StorePath)) {
            CliOutput.Error("--store-path is required.");
            return ExitCode.Usage;
        }

        bool hasPath = !string.IsNullOrWhiteSpace(settings.Path);
        bool hasImap = !string.IsNullOrWhiteSpace(settings.ImapHost);
        if (hasPath == hasImap) {
            CliOutput.Error("Specify either a [path] argument OR --imap-host (IMAP mode).");
            return ExitCode.Usage;
        }

        if (settings.MaxAttachmentMb < 0 || settings.MaxMessageMb < 0 || settings.MaxUncompressedMb < 0 || settings.MaxMessages < 0) {
            CliOutput.Error("Import size and message limits must be nonnegative; 0 explicitly allows unlimited content.");
            return ExitCode.Usage;
        }

        var store = new DmarcAggregateTimeSeriesStore(settings.StorePath);
        bool deduplicate = !settings.NoDeduplicate;

	        DmarcAggregateIngestResult result;
	        if (hasImap) {
	            if (!string.IsNullOrWhiteSpace(settings.ImapPassword)) {
	                CliOutput.Warning("--imap-password is deprecated because it can end up in the shell history. Use --imap-password-env, or leave it out to be asked.");
	            }

	            var password = ResolvePassword(settings.ImapPassword, settings.ImapPasswordEnv);
	            if (password == null) {
	                CliOutput.Error("IMAP password is required (use --imap-password-env, or run interactively to be prompted).");
	                return ExitCode.Usage;
	            }

            var options = new ImapAttachmentIngestOptions {
                Host = settings.ImapHost!.Trim(),
                Port = settings.ImapPort,
                UseSsl = !settings.ImapNoSsl,
                Username = settings.ImapUser?.Trim() ?? string.Empty,
                Password = password,
                Mailbox = string.IsNullOrWhiteSpace(settings.Mailbox) ? "INBOX" : settings.Mailbox.Trim(),
                MaxMessages = settings.MaxMessages,
                MaxMessageBytes = (long)settings.MaxMessageMb * 1024L * 1024L,
                MaxUncompressedBytes = (long)settings.MaxUncompressedMb * 1024L * 1024L,
                OnlyUnseen = !settings.IncludeSeen,
                RequireAttachments = true,
                MaxAttachmentBytes = settings.MaxAttachmentMb <= 0
                    ? 0
                    : (long)settings.MaxAttachmentMb * 1024L * 1024L,
            };
            if (!string.IsNullOrWhiteSpace(settings.ImapSubjectContains)) {
                options.SubjectContains = settings.ImapSubjectContains;
            }
            if (settings.SinceUtc.HasValue) {
                options.SinceUtc = new DateTimeOffset(DateTime.SpecifyKind(settings.SinceUtc.Value, DateTimeKind.Utc));
            }

            try {
                result = await DmarcAggregateIngestion.IngestFromImapAsync(options, store, deduplicate, cancellationToken);
            }
            catch (Exception ex) when (ex is not OperationCanceledException) {
                CliOutput.Error($"IMAP ingestion failed: {ex.Message}");
                return 1;
            }
        } else {
            try {
                result = DmarcAggregateIngestion.IngestFromPath(settings.Path!, store, deduplicate, (long)settings.MaxUncompressedMb * 1024L * 1024L);
            }
            catch (Exception ex) when (ex is not OperationCanceledException) {
                CliOutput.Error($"Path ingestion failed: {ex.Message}");
                return 1;
            }
        }

        // Reports that could not be read are named and make the command fail; the ones that could are stored.
        var problems = result.Errors.Where(static error => !string.IsNullOrWhiteSpace(error)).ToList();
        problems.ForEach(CliOutput.Warning);
        int exitCode = problems.Count == 0 ? ExitCode.Success : ExitCode.Failure;

        if (settings.Json) {
            var json = JsonSerializer.Serialize(result, JsonOptions.Default);
            Console.WriteLine(json);
            return exitCode;
        }

        var domains = result.Snapshots
            .Where(s => s != null && !string.IsNullOrWhiteSpace(s.Domain))
            .Select(s => s.Domain.Trim())
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .OrderBy(x => x, StringComparer.OrdinalIgnoreCase)
            .ToList();

        CliOutput.Success($"Ingested {result.Snapshots.Count} snapshot(s) into {settings.StorePath}.");
        if (domains.Count > 0) {
            CliOutput.Line($"Domains: {string.Join(", ", domains)}");
        }

        return exitCode;
    }

	    private static string? ResolvePassword(string? direct, string? envName) {
	        if (!string.IsNullOrWhiteSpace(direct)) {
	            return direct;
	        }
	        if (!string.IsNullOrWhiteSpace(envName)) {
	            var value = Environment.GetEnvironmentVariable(envName);
	            if (!string.IsNullOrWhiteSpace(value)) {
	                return value;
	            }
	        }

	        if (CliOutput.IsInteractive) {
	            return new SecretPrompt("IMAP password").Show();
	        }

	        return null;
	    }
}
