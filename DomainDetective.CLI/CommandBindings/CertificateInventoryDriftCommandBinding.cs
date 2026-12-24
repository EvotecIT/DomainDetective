using DomainDetective.CLI.Commands;

namespace DomainDetective.CLI;

internal static partial class CommandBindings {
    internal static Command CreateCertificateInventoryDrift() {
        var command = new Command("CertificateInventoryDrift", "Analyze certificate drift and rotation across persisted snapshots.") { Group = "Certificate inventory" };
        command.Alias("cert-inventory-drift");
        command.Examples.Add(new CommandExample("DomainDetective CertificateInventoryDrift --since-utc 2026-01-01 --changed-only"));
        command.Examples.Add(new CommandExample("DomainDetective CertificateInventoryDrift --max-endpoints 500 --json"));
        command.Examples.Add(new CommandExample("DomainDetective CertificateInventoryDrift --since-utc 2026-01-01 --csv-path ./artifacts/cert-drift.csv"));
        command.Examples.Add(new CommandExample("DomainDetective CertificateInventoryDrift --since-utc 2026-01-01 --ndjson-path ./artifacts/cert-drift.ndjson"));
        var binding = new CommandBinding<CertificateInventoryDriftSettings>(command);
        binding.Option(new[] { "--cache-dir" }, "Certificate monitor cache directory (defaults to system temp path).", "path", s => s.CacheDirectory, (s, v) => s.CacheDirectory = v);
        binding.Option(new[] { "--since-utc" }, "Only include snapshots captured since this UTC timestamp.", "utc", s => s.SinceUtc, (s, v) => s.SinceUtc = v);
        binding.Option(new[] { "--changed-only" }, "Only return endpoints where drift was observed.", null, s => s.ChangedOnly, (s, v) => s.ChangedOnly = v);
        binding.Option(new[] { "--max-endpoints" }, "Maximum endpoint rows returned.", "n", s => s.MaxEndpoints, (s, v) => s.MaxEndpoints = v);
        binding.Option(new[] { "--minimum-severity" }, "Optional minimum drift severity filter (none, low, medium, high).", "severity", s => s.MinimumSeverity, (s, v) => s.MinimumSeverity = v);
        binding.Option(new[] { "--change-kind" }, "Optional drift change-kind filter (certificate, issuer, expiry, service, auth-profile, chain-source). Repeat option to include multiple kinds.", "kind", s => s.ChangeKinds, (s, v) => s.ChangeKinds = v);
        binding.Option(new[] { "--change-kind-match" }, "Optional change-kind matching mode (any or all).", "mode", s => s.ChangeKindMatchMode, (s, v) => s.ChangeKindMatchMode = v);
        binding.Option(new[] { "--json" }, "Output JSON instead of tables.", null, s => s.Json, (s, v) => s.Json = v);
        binding.Option(new[] { "--csv-path" }, "Optional CSV output path for endpoint drift rows.", "path", s => s.CsvPath, (s, v) => s.CsvPath = v);
        binding.Option(new[] { "--ndjson-path" }, "Optional NDJSON output path for endpoint drift rows (one JSON object per line).", "path", s => s.NdjsonPath, (s, v) => s.NdjsonPath = v);
        binding.SetAction((context, settings) => new CertificateInventoryDriftCommand().ExecuteAsync(settings, context.CancellationToken));
        return command;
    }
}
