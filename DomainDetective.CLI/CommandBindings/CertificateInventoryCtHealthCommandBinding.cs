using DomainDetective.CLI.Commands;

namespace DomainDetective.CLI;

internal static partial class CommandBindings {
    internal static Command CreateCertificateInventoryCtHealth() {
        var command = new Command("CertificateInventoryCtHealth", "Build CT ingestion health timeline and threshold status from persisted snapshots.") { Group = "Certificate inventory" };
        command.Alias("cert-inventory-ct-health");
        command.Examples.Add(new CommandExample("DomainDetective CertificateInventoryCtHealth --max-failed 0 --max-circuit-open 0 --max-lag-after 5000"));
        command.Examples.Add(new CommandExample("DomainDetective CertificateInventoryCtHealth --since-utc 2026-01-01 --max-snapshots 30 --json"));
        command.Examples.Add(new CommandExample("DomainDetective CertificateInventoryCtHealth --fail-on-any-breach --csv-path ./artifacts/ct-health.csv"));
        command.Examples.Add(new CommandExample("DomainDetective CertificateInventoryCtHealth --latest-only --no-fail-on-threshold-breach"));
        var binding = new CommandBinding<CertificateInventoryCtHealthSettings>(command);
        binding.Option(new[] { "--cache-dir" }, "Certificate monitor cache directory (defaults to system temp path).", "path", s => s.CacheDirectory, (s, v) => s.CacheDirectory = v);
        binding.Option(new[] { "--since-utc" }, "Only include snapshots captured since this UTC timestamp.", "utc", s => s.SinceUtc, (s, v) => s.SinceUtc = v);
        binding.Option(new[] { "--until-utc" }, "Only include snapshots captured up to this UTC timestamp.", "utc", s => s.UntilUtc, (s, v) => s.UntilUtc = v);
        binding.Option(new[] { "--latest-only" }, "Only evaluate the latest snapshot after date filtering.", null, s => s.LatestOnly, (s, v) => s.LatestOnly = v);
        binding.Option(new[] { "--max-snapshots" }, "Maximum snapshot rows returned.", "n", s => s.MaxSnapshots, (s, v) => s.MaxSnapshots = v);
        binding.Option(new[] { "--max-failed" }, "Alert threshold: maximum allowed diagnostics in Failed state.", "n", s => s.MaxFailed, (s, v) => s.MaxFailed = v);
        binding.Option(new[] { "--max-circuit-open" }, "Alert threshold: maximum allowed diagnostics in CircuitOpen state.", "n", s => s.MaxCircuitOpen, (s, v) => s.MaxCircuitOpen = v);
        binding.Option(new[] { "--max-lag-after" }, "Alert threshold: maximum allowed LagAfter value across diagnostics.", "n", s => s.MaxLagAfter, (s, v) => s.MaxLagAfter = v);
        binding.Option(new[] { "--fail-on-any-breach" }, "Evaluate all returned snapshots for exit code. By default only the latest row gates exit code.", null, s => s.FailOnAnyBreach, (s, v) => s.FailOnAnyBreach = v);
        binding.Option(new[] { "--no-fail-on-threshold-breach" }, "Do not return non-zero exit code when thresholds are breached.", null, s => s.NoFailOnThresholdBreach, (s, v) => s.NoFailOnThresholdBreach = v);
        binding.Option(new[] { "--json" }, "Output JSON instead of tables.", null, s => s.Json, (s, v) => s.Json = v);
        binding.Option(new[] { "--csv-path" }, "Optional CSV output path.", "path", s => s.CsvPath, (s, v) => s.CsvPath = v);
        binding.Option(new[] { "--ndjson-path" }, "Optional NDJSON output path.", "path", s => s.NdjsonPath, (s, v) => s.NdjsonPath = v);
        binding.SetAction((context, settings) => new CertificateInventoryCtHealthCommand().ExecuteAsync(settings, context.CancellationToken));
        return command;
    }
}
