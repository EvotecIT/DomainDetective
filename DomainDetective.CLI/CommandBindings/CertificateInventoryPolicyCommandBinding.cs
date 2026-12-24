using DomainDetective.CLI.Commands;

namespace DomainDetective.CLI;

internal static partial class CommandBindings {
    internal static Command CreateCertificateInventoryPolicy() {
        var command = new Command("CertificateInventoryPolicy", "Evaluate certificate inventory against baseline policy profiles.") { Group = "Certificate inventory" };
        command.Alias("cert-inventory-policy");
        command.Examples.Add(new CommandExample("DomainDetective CertificateInventoryPolicy --since-utc 2026-01-01"));
        command.Examples.Add(new CommandExample("DomainDetective CertificateInventoryPolicy --baseline-profile Strict --json"));
        command.Examples.Add(new CommandExample("DomainDetective CertificateInventoryPolicy --baseline-profile Legacy --include-compliant --max-endpoints 500"));
        command.Examples.Add(new CommandExample("DomainDetective CertificateInventoryPolicy --baseline-profile Balanced --csv-path ./artifacts/policy.csv"));
        command.Examples.Add(new CommandExample("DomainDetective CertificateInventoryPolicy --baseline-profile Balanced --policy-overrides-path ./policy-overrides.json --json"));
        command.Examples.Add(new CommandExample("DomainDetective CertificateInventoryPolicy --baseline-profile Balanced --ndjson-path ./artifacts/policy.ndjson"));
        var binding = new CommandBinding<CertificateInventoryPolicySettings>(command);
        binding.Option(new[] { "--cache-dir" }, "Certificate monitor cache directory (defaults to system temp path).", "path", s => s.CacheDirectory, (s, v) => s.CacheDirectory = v);
        binding.Option(new[] { "--since-utc" }, "Only include snapshots captured since this UTC timestamp.", "utc", s => s.SinceUtc, (s, v) => s.SinceUtc = v);
        binding.Option(new[] { "--baseline-profile" }, "Baseline policy profile (Strict, Balanced, Legacy).", "name", s => s.BaselineProfile, (s, v) => s.BaselineProfile = v);
        binding.Option(new[] { "--include-compliant" }, "Include endpoints with no policy violations.", null, s => s.IncludeCompliant, (s, v) => s.IncludeCompliant = v);
        binding.Option(new[] { "--max-endpoints" }, "Maximum endpoint rows returned.", "n", s => s.MaxEndpoints, (s, v) => s.MaxEndpoints = v);
        binding.Option(new[] { "--json" }, "Output JSON instead of tables.", null, s => s.Json, (s, v) => s.Json = v);
        binding.Option(new[] { "--csv-path" }, "Optional CSV output path for endpoint policy rows.", "path", s => s.CsvPath, (s, v) => s.CsvPath = v);
        binding.Option(new[] { "--ndjson-path" }, "Optional NDJSON output path for endpoint policy rows (one JSON object per line).", "path", s => s.NdjsonPath, (s, v) => s.NdjsonPath = v);
        binding.Option(new[] { "--policy-overrides-path" }, "Optional JSON file path with policy override rules.", "path", s => s.PolicyOverridesPath, (s, v) => s.PolicyOverridesPath = v);
        binding.Option(new[] { "--desired-state-path" }, "Optional desired state configuration path used to resolve certificate inventory policy settings.", "path", s => s.DesiredStatePath, (s, v) => s.DesiredStatePath = v);
        binding.Option(new[] { "--desired-state-domain" }, "Domain/subject used to resolve desired state overrides when --desired-state-path is used.", "domain", s => s.DesiredStateDomain, (s, v) => s.DesiredStateDomain = v);
        binding.Option(new[] { "--mail-classification" }, "Optional mail classification used when resolving desired state overrides.", "classification", s => s.MailClassification, (s, v) => s.MailClassification = v);
        binding.SetAction((context, settings) => new CertificateInventoryPolicyCommand().ExecuteAsync(settings, context.CancellationToken));
        return command;
    }
}
