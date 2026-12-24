using DomainDetective.CLI.Commands;

namespace DomainDetective.CLI;

internal static partial class CommandBindings {
    internal static Command CreateCertificateInventoryPolicyDrift() {
        var command = new Command("CertificateInventoryPolicyDrift", "Compare policy drift between two certificate inventory snapshots.") { Group = "Certificate inventory" };
        command.Alias("cert-inventory-policy-drift");
        command.Examples.Add(new CommandExample("DomainDetective CertificateInventoryPolicyDrift --changed-only"));
        command.Examples.Add(new CommandExample("DomainDetective CertificateInventoryPolicyDrift --baseline-profile Strict --since-utc 2026-01-01 --json"));
        command.Examples.Add(new CommandExample("DomainDetective CertificateInventoryPolicyDrift --previous-utc 2026-02-01 --current-utc 2026-02-15 --changed-only"));
        command.Examples.Add(new CommandExample("DomainDetective CertificateInventoryPolicyDrift --previous-index 2 --current-index 1 --json"));
        command.Examples.Add(new CommandExample("DomainDetective CertificateInventoryPolicyDrift --baseline-profile Balanced --csv-path ./artifacts/policy-drift.csv"));
        command.Examples.Add(new CommandExample("DomainDetective CertificateInventoryPolicyDrift --baseline-profile Balanced --policy-overrides-path ./policy-overrides.json --json"));
        command.Examples.Add(new CommandExample("DomainDetective CertificateInventoryPolicyDrift --baseline-profile Balanced --ndjson-path ./artifacts/policy-drift.ndjson"));
        var binding = new CommandBinding<CertificateInventoryPolicyDriftSettings>(command);
        binding.Option(new[] { "--cache-dir" }, "Certificate monitor cache directory (defaults to system temp path).", "path", s => s.CacheDirectory, (s, v) => s.CacheDirectory = v);
        binding.Option(new[] { "--since-utc" }, "Only include snapshots captured since this UTC timestamp.", "utc", s => s.SinceUtc, (s, v) => s.SinceUtc = v);
        binding.Option(new[] { "--previous-utc" }, "Optional previous snapshot UTC selector (latest snapshot at or before timestamp).", "utc", s => s.PreviousUtc, (s, v) => s.PreviousUtc = v);
        binding.Option(new[] { "--previous-index" }, "Optional zero-based selector for previous snapshot from latest to oldest (0 = latest).", "n", s => s.PreviousIndex, (s, v) => s.PreviousIndex = v);
        binding.Option(new[] { "--current-utc" }, "Optional current snapshot UTC selector (latest snapshot at or before timestamp).", "utc", s => s.CurrentUtc, (s, v) => s.CurrentUtc = v);
        binding.Option(new[] { "--current-index" }, "Optional zero-based selector for current snapshot from latest to oldest (0 = latest).", "n", s => s.CurrentIndex, (s, v) => s.CurrentIndex = v);
        binding.Option(new[] { "--baseline-profile" }, "Baseline policy profile (Strict, Balanced, Legacy).", "name", s => s.BaselineProfile, (s, v) => s.BaselineProfile = v);
        binding.Option(new[] { "--changed-only" }, "Only return endpoint rows with detected policy drift.", null, s => s.ChangedOnly, (s, v) => s.ChangedOnly = v);
        binding.Option(new[] { "--max-endpoints" }, "Maximum endpoint rows returned.", "n", s => s.MaxEndpoints, (s, v) => s.MaxEndpoints = v);
        binding.Option(new[] { "--json" }, "Output JSON instead of tables.", null, s => s.Json, (s, v) => s.Json = v);
        binding.Option(new[] { "--csv-path" }, "Optional CSV output path for endpoint policy drift rows.", "path", s => s.CsvPath, (s, v) => s.CsvPath = v);
        binding.Option(new[] { "--ndjson-path" }, "Optional NDJSON output path for endpoint policy drift rows (one JSON object per line).", "path", s => s.NdjsonPath, (s, v) => s.NdjsonPath = v);
        binding.Option(new[] { "--policy-overrides-path" }, "Optional JSON file path with policy override rules.", "path", s => s.PolicyOverridesPath, (s, v) => s.PolicyOverridesPath = v);
        binding.SetAction((context, settings) => new CertificateInventoryPolicyDriftCommand().ExecuteAsync(settings, context.CancellationToken));
        return command;
    }
}
