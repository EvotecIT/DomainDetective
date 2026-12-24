using DomainDetective.CLI.Commands;

namespace DomainDetective.CLI;

internal static partial class CommandBindings {
    internal static Command CreateImportTlsRptReportSnapshot() {
        var command = new Command("ImportTlsRptReportSnapshot", "Import TLS-RPT JSON reports into a time-series store.") { Group = "Import and history" };
        command.Examples.Add(new CommandExample("DomainDetective ImportTlsRptReportSnapshot example.com ./Reports/TLSRPT --store-path ./Store"));
        command.Examples.Add(new CommandExample("DomainDetective ImportTlsRptReportSnapshot example.com --store-path ./Store --imap-host imap.example.com --imap-user user@example.com --imap-password-env TLSRPT_IMAP_PASSWORD --mailbox INBOX --since-utc 2025-01-01"));
        var binding = new CommandBinding<ImportTlsRptReportSnapshotSettings>(command);
        binding.Argument<string>("domain", "Domain these TLS-RPT reports belong to (policy domain).", required: true, (s, v) => s.Domain = v);
        binding.Argument<string>("path", "Path to a report file/folder/wildcard (JSON/GZ/ZIP). If omitted, IMAP mode is used.", required: false, (s, v) => s.Path = v);
        binding.Option(new[] { "--store", "--store-path" }, "Root directory for snapshot storage.", "path", s => s.StorePath, (s, v) => s.StorePath = v);
        binding.Option(new[] { "--no-deduplicate" }, "Disable in-run deduplication (by report-id/date-range/org/domain).", null, s => s.NoDeduplicate, (s, v) => s.NoDeduplicate = v);
        binding.Option(new[] { "--json" }, "Output JSON instead of a console summary.", null, s => s.Json, (s, v) => s.Json = v);
        binding.Option(new[] { "--imap-host" }, "IMAP host used for mailbox ingestion.", "host", s => s.ImapHost, (s, v) => s.ImapHost = v);
        binding.Option(new[] { "--imap-port" }, "IMAP port (default 993).", "port", s => s.ImapPort, (s, v) => s.ImapPort = v);
        binding.Option(new[] { "--imap-no-ssl" }, "Disable SSL/TLS for IMAP connection.", null, s => s.ImapNoSsl, (s, v) => s.ImapNoSsl = v);
        binding.Option(new[] { "--imap-user" }, "IMAP username.", "user", s => s.ImapUser, (s, v) => s.ImapUser = v);
        binding.Option(new[] { "--imap-password" }, "IMAP password (deprecated; prefer --imap-password-env or prompt).", "password", s => s.ImapPassword, (s, v) => s.ImapPassword = v);
        binding.Option(new[] { "--imap-password-env" }, "Environment variable name containing IMAP password.", "envvar", s => s.ImapPasswordEnv, (s, v) => s.ImapPasswordEnv = v);
        binding.Option(new[] { "--mailbox" }, "Mailbox folder name (default INBOX).", "name", s => s.Mailbox, (s, v) => s.Mailbox = v);
        binding.Option(new[] { "--imap-subject-contains" }, "Only scan messages with a subject containing this string (IMAP mode).", "text", s => s.ImapSubjectContains, (s, v) => s.ImapSubjectContains = v);
        binding.Option(new[] { "--since-utc" }, "Only fetch messages delivered since this UTC date/time.", "utc", s => s.SinceUtc, (s, v) => s.SinceUtc = v);
        binding.Option(new[] { "--max-messages" }, "Maximum number of messages to scan (default 500).", "n", s => s.MaxMessages, (s, v) => s.MaxMessages = v);
        binding.Option(new[] { "--max-attachment-mb" }, "Maximum attachment size to decode in MB (0 for unlimited).", "mb", s => s.MaxAttachmentMb, (s, v) => s.MaxAttachmentMb = v);
        binding.Option(new[] { "--max-message-mb" }, "Maximum raw IMAP message size in MB before MIME parsing (0 for unlimited).", "mb", s => s.MaxMessageMb, (s, v) => s.MaxMessageMb = v);
        binding.Option(new[] { "--max-uncompressed-mb" }, "Maximum expanded report size in MB for file and IMAP imports (0 for unlimited).", "mb", s => s.MaxUncompressedMb, (s, v) => s.MaxUncompressedMb = v);
        binding.Option(new[] { "--include-seen" }, "Include seen messages (default scans only unseen).", null, s => s.IncludeSeen, (s, v) => s.IncludeSeen = v);
        binding.SetAction((context, settings) => new ImportTlsRptReportSnapshotCommand().ExecuteAsync(settings, context.CancellationToken));
        return command;
    }
}
