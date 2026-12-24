using DomainDetective.CLI.Commands;

namespace DomainDetective.CLI;

internal static partial class CommandBindings {
    internal static Command CreateImportRegistrationSnapshot() {
        var command = new Command("ImportRegistrationSnapshot", "Capture WHOIS/RDAP registration snapshot into a time-series store.") { Group = "Import and history" };
        command.Examples.Add(new CommandExample("DomainDetective ImportRegistrationSnapshot example.com --store-path ./Store"));
        var binding = new CommandBinding<ImportRegistrationSnapshotSettings>(command);
        binding.Argument<string>("domain", "Domain to query.", required: true, (s, v) => s.Domain = v);
        binding.Option(new[] { "--store", "--store-path" }, "Root directory for snapshot storage.", "path", s => s.StorePath, (s, v) => s.StorePath = v);
        binding.Option(new[] { "--skip-rdap" }, "Skip RDAP query (use WHOIS only).", null, s => s.SkipRdap, (s, v) => s.SkipRdap = v);
        binding.Option(new[] { "--skip-whois" }, "Skip WHOIS query (use RDAP only).", null, s => s.SkipWhois, (s, v) => s.SkipWhois = v);
        binding.Option(new[] { "--whois-timeout-seconds" }, "WHOIS timeout in seconds (default 30).", "seconds", s => s.WhoisTimeoutSeconds, (s, v) => s.WhoisTimeoutSeconds = v);
        binding.Option(new[] { "--json" }, "Output JSON instead of a console summary.", null, s => s.Json, (s, v) => s.Json = v);
        binding.SetAction((context, settings) => new ImportRegistrationSnapshotCommand().ExecuteAsync(settings, context.CancellationToken));
        return command;
    }
}
