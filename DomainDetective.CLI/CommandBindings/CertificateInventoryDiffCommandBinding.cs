using DomainDetective.CLI.Commands;

namespace DomainDetective.CLI;

internal static partial class CommandBindings {
    internal static Command CreateCertificateInventoryDiff() {
        var command = new Command("CertificateInventoryDiff", "Compare two certificate inventory snapshots.") { Group = "Certificate inventory" };
        command.Alias("cert-inventory-diff");
        command.Examples.Add(new CommandExample("DomainDetective CertificateInventoryDiff --since-utc 2026-01-01"));
        command.Examples.Add(new CommandExample("DomainDetective CertificateInventoryDiff --previous-utc 2026-02-01 --current-utc 2026-02-15 --json"));
        command.Examples.Add(new CommandExample("DomainDetective CertificateInventoryDiff --previous-index 2 --current-index 1 --json"));
        command.Examples.Add(new CommandExample("DomainDetective CertificateInventoryDiff --since-utc 2026-01-01 --csv-path ./artifacts/cert-diff.csv"));
        command.Examples.Add(new CommandExample("DomainDetective CertificateInventoryDiff --since-utc 2026-01-01 --ndjson-path ./artifacts/cert-diff.ndjson"));
        var binding = new CommandBinding<CertificateInventoryDiffSettings>(command);
        binding.Option(new[] { "--cache-dir" }, "Certificate monitor cache directory (defaults to system temp path).", "path", s => s.CacheDirectory, (s, v) => s.CacheDirectory = v);
        binding.Option(new[] { "--since-utc" }, "Only include snapshots captured since this UTC timestamp.", "utc", s => s.SinceUtc, (s, v) => s.SinceUtc = v);
        binding.Option(new[] { "--previous-utc" }, "Timestamp selector for the previous snapshot.", "utc", s => s.PreviousUtc, (s, v) => s.PreviousUtc = v);
        binding.Option(new[] { "--previous-index" }, "Zero-based selector for previous snapshot from latest to oldest (0 = latest).", "n", s => s.PreviousIndex, (s, v) => s.PreviousIndex = v);
        binding.Option(new[] { "--current-utc" }, "Timestamp selector for the current snapshot.", "utc", s => s.CurrentUtc, (s, v) => s.CurrentUtc = v);
        binding.Option(new[] { "--current-index" }, "Zero-based selector for current snapshot from latest to oldest (0 = latest).", "n", s => s.CurrentIndex, (s, v) => s.CurrentIndex = v);
        binding.Option(new[] { "--include-unchanged" }, "Include unchanged endpoints in output.", null, s => s.IncludeUnchanged, (s, v) => s.IncludeUnchanged = v);
        binding.Option(new[] { "--max-endpoints" }, "Maximum endpoint rows returned.", "n", s => s.MaxEndpoints, (s, v) => s.MaxEndpoints = v);
        binding.Option(new[] { "--json" }, "Output JSON instead of tables.", null, s => s.Json, (s, v) => s.Json = v);
        binding.Option(new[] { "--csv-path" }, "Optional CSV output path for endpoint diff rows.", "path", s => s.CsvPath, (s, v) => s.CsvPath = v);
        binding.Option(new[] { "--ndjson-path" }, "Optional NDJSON output path for endpoint diff rows (one JSON object per line).", "path", s => s.NdjsonPath, (s, v) => s.NdjsonPath = v);
        binding.SetAction((context, settings) => new CertificateInventoryDiffCommand().ExecuteAsync(settings, context.CancellationToken));
        return command;
    }
}
