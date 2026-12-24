using DomainDetective.CLI.Commands;

namespace DomainDetective.CLI;

internal static partial class CommandBindings {
    internal static Command CreateCertificateInventorySummary() {
        var command = new Command("CertificateInventorySummary", "Summarize persisted certificate inventory snapshots.") { Group = "Certificate inventory" };
        command.Alias("cert-inventory-summary");
        command.Examples.Add(new CommandExample("DomainDetective CertificateInventorySummary --since-utc 2026-01-01"));
        command.Examples.Add(new CommandExample("DomainDetective CertificateInventorySummary --cache-dir ./cert-monitor --json"));
        command.Examples.Add(new CommandExample("DomainDetective CertificateInventorySummary --since-utc 2026-01-01 --csv-path ./artifacts/cert-summary.csv"));
        command.Examples.Add(new CommandExample("DomainDetective CertificateInventorySummary --since-utc 2026-01-01 --csv-path ./artifacts/cert-summary.csv.gz"));
        command.Examples.Add(new CommandExample("DomainDetective CertificateInventorySummary --since-utc 2026-01-01 --ndjson-path ./artifacts/cert-summary.ndjson"));
        var binding = new CommandBinding<CertificateInventorySummarySettings>(command);
        binding.Option(new[] { "--cache-dir" }, "Certificate monitor cache directory (defaults to system temp path).", "path", s => s.CacheDirectory, (s, v) => s.CacheDirectory = v);
        binding.Option(new[] { "--since-utc" }, "Only include snapshots captured since this UTC timestamp.", "utc", s => s.SinceUtc, (s, v) => s.SinceUtc = v);
        binding.SetAction((context, settings) => new CertificateInventorySummaryCommand().ExecuteAsync(settings, context.CancellationToken));
        return command;
    }
}
