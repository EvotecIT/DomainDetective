using DomainDetective.CLI.Commands;

namespace DomainDetective.CLI;

internal static partial class CommandBindings {
    internal static Command CreateCertificateInventorySnapshots() {
        var command = new Command("CertificateInventorySnapshots", "List persisted certificate inventory snapshots and key metrics.") { Group = "Certificate inventory" };
        command.Alias("cert-inventory-snapshots");
        command.Examples.Add(new CommandExample("DomainDetective CertificateInventorySnapshots"));
        command.Examples.Add(new CommandExample("DomainDetective CertificateInventorySnapshots --since-utc 2026-01-01 --until-utc 2026-02-01"));
        command.Examples.Add(new CommandExample("DomainDetective CertificateInventorySnapshots --max-snapshots 100 --json"));
        command.Examples.Add(new CommandExample("DomainDetective CertificateInventorySnapshots --csv-path ./artifacts/cert-snapshots.csv"));
        command.Examples.Add(new CommandExample("DomainDetective CertificateInventorySnapshots --ndjson-path ./artifacts/cert-snapshots.ndjson"));
        var binding = new CommandBinding<CertificateInventorySnapshotsSettings>(command);
        binding.Option(new[] { "--cache-dir" }, "Certificate monitor cache directory (defaults to system temp path).", "path", s => s.CacheDirectory, (s, v) => s.CacheDirectory = v);
        binding.Option(new[] { "--since-utc" }, "Only include snapshots captured since this UTC timestamp.", "utc", s => s.SinceUtc, (s, v) => s.SinceUtc = v);
        binding.Option(new[] { "--until-utc" }, "Only include snapshots captured up to this UTC timestamp.", "utc", s => s.UntilUtc, (s, v) => s.UntilUtc = v);
        binding.Option(new[] { "--max-snapshots" }, "Maximum snapshot rows returned.", "n", s => s.MaxSnapshots, (s, v) => s.MaxSnapshots = v);
        binding.Option(new[] { "--json" }, "Output JSON instead of tables.", null, s => s.Json, (s, v) => s.Json = v);
        binding.Option(new[] { "--csv-path" }, "Optional CSV output path for snapshot catalog rows.", "path", s => s.CsvPath, (s, v) => s.CsvPath = v);
        binding.Option(new[] { "--ndjson-path" }, "Optional NDJSON output path for snapshot catalog rows (one JSON object per line).", "path", s => s.NdjsonPath, (s, v) => s.NdjsonPath = v);
        binding.SetAction((context, settings) => new CertificateInventorySnapshotsCommand().ExecuteAsync(settings, context.CancellationToken));
        return command;
    }
}
