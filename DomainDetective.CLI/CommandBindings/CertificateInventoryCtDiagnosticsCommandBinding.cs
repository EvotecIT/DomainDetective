using DomainDetective.CLI.Commands;

namespace DomainDetective.CLI;

internal static partial class CommandBindings {
    internal static Command CreateCertificateInventoryCtDiagnostics() {
        var command = new Command("CertificateInventoryCtDiagnostics", "Query persisted native CT ingestion diagnostics.") { Group = "Certificate inventory" };
        command.Alias("cert-inventory-ct-diagnostics");
        command.Examples.Add(new CommandExample("DomainDetective CertificateInventoryCtDiagnostics --state Failed"));
        command.Examples.Add(new CommandExample("DomainDetective CertificateInventoryCtDiagnostics --state CircuitOpen --lag-after-min 10000"));
        command.Examples.Add(new CommandExample("DomainDetective CertificateInventoryCtDiagnostics --latest-only --max-failed 0 --max-circuit-open 0 --max-lag-after 5000"));
        command.Examples.Add(new CommandExample("DomainDetective CertificateInventoryCtDiagnostics --since-utc 2026-01-01 --latest-only --json"));
        command.Examples.Add(new CommandExample("DomainDetective CertificateInventoryCtDiagnostics --log-url-contains ct.googleapis.com --csv-path ./artifacts/ct-diag.csv"));
        command.Examples.Add(new CommandExample("DomainDetective CertificateInventoryCtDiagnostics --failure-only --ndjson-path ./artifacts/ct-diag.ndjson"));
        var binding = new CommandBinding<CertificateInventoryCtDiagnosticsSettings>(command);
        binding.Option(new[] { "--cache-dir" }, "Certificate monitor cache directory (defaults to system temp path).", "path", s => s.CacheDirectory, (s, v) => s.CacheDirectory = v);
        binding.Option(new[] { "--since-utc" }, "Only include snapshots captured since this UTC timestamp.", "utc", s => s.SinceUtc, (s, v) => s.SinceUtc = v);
        binding.Option(new[] { "--until-utc" }, "Only include snapshots captured up to this UTC timestamp.", "utc", s => s.UntilUtc, (s, v) => s.UntilUtc = v);
        binding.Option(new[] { "--latest-only" }, "Only evaluate the latest snapshot after date filtering.", null, s => s.LatestOnly, (s, v) => s.LatestOnly = v);
        binding.Option(new[] { "--state" }, "State filter(s): Succeeded, Failed, CircuitOpen, Unknown. Repeat for multiple values.", "state", s => s.States, (s, v) => s.States = v);
        binding.Option(new[] { "--log-url-contains" }, "Optional contains filter applied to diagnostic log URL.", "text", s => s.LogUrlContains, (s, v) => s.LogUrlContains = v);
        binding.Option(new[] { "--scope-contains" }, "Optional contains filter applied to diagnostic scope.", "text", s => s.ScopeContains, (s, v) => s.ScopeContains = v);
        binding.Option(new[] { "--circuit-open-only" }, "Only return diagnostics currently marked as circuit open.", null, s => s.CircuitOpenOnly, (s, v) => s.CircuitOpenOnly = v);
        binding.Option(new[] { "--failure-only" }, "Only return diagnostics that include failure messages.", null, s => s.FailureOnly, (s, v) => s.FailureOnly = v);
        binding.Option(new[] { "--lag-before-min" }, "Optional minimum LagBefore value.", "n", s => s.LagBeforeMin, (s, v) => s.LagBeforeMin = v);
        binding.Option(new[] { "--lag-before-max" }, "Optional maximum LagBefore value.", "n", s => s.LagBeforeMax, (s, v) => s.LagBeforeMax = v);
        binding.Option(new[] { "--lag-after-min" }, "Optional minimum LagAfter value.", "n", s => s.LagAfterMin, (s, v) => s.LagAfterMin = v);
        binding.Option(new[] { "--lag-after-max" }, "Optional maximum LagAfter value.", "n", s => s.LagAfterMax, (s, v) => s.LagAfterMax = v);
        binding.Option(new[] { "--max-failed" }, "Alert threshold: maximum allowed diagnostics in Failed state.", "n", s => s.MaxFailed, (s, v) => s.MaxFailed = v);
        binding.Option(new[] { "--max-circuit-open" }, "Alert threshold: maximum allowed diagnostics in CircuitOpen state.", "n", s => s.MaxCircuitOpen, (s, v) => s.MaxCircuitOpen = v);
        binding.Option(new[] { "--max-lag-after" }, "Alert threshold: maximum allowed LagAfter value across matched diagnostics.", "n", s => s.MaxLagAfter, (s, v) => s.MaxLagAfter = v);
        binding.Option(new[] { "--no-fail-on-threshold-breach" }, "Do not return non-zero exit code when thresholds are breached.", null, s => s.NoFailOnThresholdBreach, (s, v) => s.NoFailOnThresholdBreach = v);
        binding.Option(new[] { "--max-results" }, "Maximum number of rows returned.", "n", s => s.MaxResults, (s, v) => s.MaxResults = v);
        binding.Option(new[] { "--json" }, "Output JSON instead of tables.", null, s => s.Json, (s, v) => s.Json = v);
        binding.Option(new[] { "--csv-path" }, "Optional CSV output path.", "path", s => s.CsvPath, (s, v) => s.CsvPath = v);
        binding.Option(new[] { "--ndjson-path" }, "Optional NDJSON output path.", "path", s => s.NdjsonPath, (s, v) => s.NdjsonPath = v);
        binding.SetAction((context, settings) => new CertificateInventoryCtDiagnosticsCommand().ExecuteAsync(settings, context.CancellationToken));
        return command;
    }
}
