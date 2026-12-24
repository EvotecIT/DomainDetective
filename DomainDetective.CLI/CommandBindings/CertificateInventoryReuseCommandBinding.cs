using DomainDetective.CLI.Commands;

namespace DomainDetective.CLI;

internal static partial class CommandBindings {
    internal static Command CreateCertificateInventoryReuse() {
        var command = new Command("CertificateInventoryReuse", "Map certificate reuse and endpoint assignment across persisted snapshots.") { Group = "Certificate inventory" };
        command.Alias("cert-inventory-reuse");
        command.Examples.Add(new CommandExample("DomainDetective CertificateInventoryReuse --since-utc 2026-01-01"));
        command.Examples.Add(new CommandExample("DomainDetective CertificateInventoryReuse --include-singletons --max-certificates 500 --json"));
        command.Examples.Add(new CommandExample("DomainDetective CertificateInventoryReuse --since-utc 2026-01-01 --csv-path ./artifacts/cert-reuse.csv"));
        command.Examples.Add(new CommandExample("DomainDetective CertificateInventoryReuse --since-utc 2026-01-01 --ndjson-path ./artifacts/cert-reuse.ndjson"));
        var binding = new CommandBinding<CertificateInventoryReuseSettings>(command);
        binding.Option(new[] { "--cache-dir" }, "Certificate monitor cache directory (defaults to system temp path).", "path", s => s.CacheDirectory, (s, v) => s.CacheDirectory = v);
        binding.Option(new[] { "--since-utc" }, "Only include snapshots captured since this UTC timestamp.", "utc", s => s.SinceUtc, (s, v) => s.SinceUtc = v);
        binding.Option(new[] { "--include-singletons" }, "Include certificates assigned to only one endpoint.", null, s => s.IncludeSingletons, (s, v) => s.IncludeSingletons = v);
        binding.Option(new[] { "--min-endpoints" }, "Minimum endpoint count required per certificate row.", "n", s => s.MinEndpoints, (s, v) => s.MinEndpoints = v);
        binding.Option(new[] { "--max-certificates" }, "Maximum certificate rows returned.", "n", s => s.MaxCertificates, (s, v) => s.MaxCertificates = v);
        binding.Option(new[] { "--max-endpoints-per-certificate" }, "Maximum endpoint references returned per certificate row.", "n", s => s.MaxEndpointsPerCertificate, (s, v) => s.MaxEndpointsPerCertificate = v);
        binding.Option(new[] { "--json" }, "Output JSON instead of tables.", null, s => s.Json, (s, v) => s.Json = v);
        binding.Option(new[] { "--csv-path" }, "Optional CSV output path for certificate reuse rows.", "path", s => s.CsvPath, (s, v) => s.CsvPath = v);
        binding.Option(new[] { "--ndjson-path" }, "Optional NDJSON output path for certificate reuse rows (one JSON object per line).", "path", s => s.NdjsonPath, (s, v) => s.NdjsonPath = v);
        binding.SetAction((context, settings) => new CertificateInventoryReuseCommand().ExecuteAsync(settings, context.CancellationToken));
        return command;
    }
}
