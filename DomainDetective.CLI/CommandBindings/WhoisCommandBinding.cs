namespace DomainDetective.CLI;

internal static partial class CommandBindings {
    internal static Command CreateWhois() {
        var command = new Command("Whois", "Query WHOIS information.") { Group = "Registration and routing" };
        command.Examples.Add(new CommandExample("DomainDetective Whois example.com"));
        command.Examples.Add(new CommandExample("DomainDetective Whois example.com --snapshot-path ./whois --diff"));
        var binding = new CommandBinding<WhoisSettings>(command);
        binding.Argument<string>("domain", "Domain name to query.", required: true, (s, v) => s.Domain = v);
        binding.Option(new[] { "--snapshot-path" }, "Optional directory for snapshot storage.", "path", s => s.SnapshotPath, (s, v) => s.SnapshotPath = v);
        binding.Option(new[] { "--diff" }, "Show differences to previous snapshot.", null, s => s.Diff, (s, v) => s.Diff = v);
        binding.SetAction((context, settings) => new WhoisCommand().ExecuteAsync(settings, context.CancellationToken));
        return command;
    }
}
