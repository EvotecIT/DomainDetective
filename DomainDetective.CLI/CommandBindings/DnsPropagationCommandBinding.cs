namespace DomainDetective.CLI;

internal static partial class CommandBindings {
    internal static Command CreateDnsPropagation() {
        var command = new Command("DnsPropagation", "Check DNS propagation across well-known public resolvers.") { Group = "DNS and network" };
        command.Examples.Add(new CommandExample("DomainDetective DnsPropagation --domain example.com --record-type A"));
        var binding = new CommandBinding<DnsPropagationSettings>(command);
        binding.Option(new[] { "--domain" }, "Domain to query.", "domain", s => s.Domain, (s, v) => s.Domain = v);
        binding.Option(new[] { "--record-type" }, "Record type to check.", "type", s => s.RecordType, (s, v) => s.RecordType = v);
        binding.Option(new[] { "--servers-file" }, "Optional file containing DNS server definitions.", "path", s => s.ServersFile, (s, v) => s.ServersFile = v);
        binding.Option(new[] { "--all-servers" }, "Ask every server in the built-in list (about 9,400, most no longer answer) instead of the default set.", null, s => s.AllServers, (s, v) => s.AllServers = v);
        binding.Option(new[] { "--json" }, "Output JSON results.", null, s => s.Json, (s, v) => s.Json = v);
        binding.Option(new[] { "--compare-results" }, "Compare results across servers.", null, s => s.Compare, (s, v) => s.Compare = v);
        binding.Option(new[] { "--snapshot-path" }, "Directory for storing snapshots.", "path", s => s.SnapshotPath, (s, v) => s.SnapshotPath = v);
        binding.Option(new[] { "--diff" }, "Show differences to previous snapshot.", null, s => s.Diff, (s, v) => s.Diff = v);
        binding.Option(new[] { "--max-parallelism" }, "Maximum number of concurrent queries (default 32).", "n", s => s.MaxParallelism, (s, v) => s.MaxParallelism = v);
        binding.Option(new[] { "--no-progress" }, "Disable progress display.", null, s => s.NoProgress, (s, v) => s.NoProgress = v);
        binding.Option(new[] { "--geo" }, "Include geolocation information.", null, s => s.Geo, (s, v) => s.Geo = v);
        binding.Option(new[] { "--validate-asn" }, "Verify that server IPs are announced by expected ASNs.", null, s => s.ValidateAsn, (s, v) => s.ValidateAsn = v);
        binding.SetAction((context, settings) => new DnsPropagationCommand().ExecuteAsync(settings, context.CancellationToken));
        return command;
    }
}
