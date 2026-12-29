namespace DomainDetective.CLI;

internal static partial class CommandBindings {
    internal static Command CreateDnsBenchmark() {
        var command = new Command("DnsBenchmark", "Find the fastest reliable DNS server, compared with the one you use now.") { Group = "DNS and network" };
        command.Examples.Add(new CommandExample("domaindetective DnsBenchmark"));
        command.Examples.Add(new CommandExample("domaindetective DnsBenchmark --servers Cloudflare,Quad9,Office=10.0.0.53 --domains example.com,example.org"));
        command.Examples.Add(new CommandExample("domaindetective DnsBenchmark --https --attempts 10"));
        var binding = new CommandBinding<DnsBenchmarkSettings>(command);
        binding.Option(new[] { "--servers" }, "Servers to compare: Cloudflare, Google, Quad9, OpenDNS, AdGuard, addresses, or name=address (default: the five named ones).", "list", s => s.Servers, (s, v) => s.Servers = v);
        binding.Option(new[] { "--domains" }, "Names to look up, separated by commas. Every compared server gets to see them.", "list", s => s.Domains, (s, v) => s.Domains = v);
        binding.Option(new[] { "--types" }, "Record types to look up, separated by commas.", "list", s => s.Types, (s, v) => s.Types = v);
        binding.Option(new[] { "--attempts" }, "How often each question is asked.", "n", s => s.Attempts, (s, v) => s.Attempts = v);
        binding.Option(new[] { "--max-parallelism" }, "Questions in flight at the same time, over all servers.", "n", s => s.MaxParallelism, (s, v) => s.MaxParallelism = v);
        binding.Option(new[] { "--timeout" }, "Milliseconds a server has to answer.", "ms", s => s.TimeoutMs, (s, v) => s.TimeoutMs = v);
        binding.Option(new[] { "--https" }, "Ask the named public servers with DNS over HTTPS instead of plain DNS. The current server is always asked with plain DNS.", null, s => s.Https, (s, v) => s.Https = v);
        binding.Option(new[] { "--new-connections" }, "Open a new connection for every question, which shows the cost of the first lookup.", null, s => s.NewConnections, (s, v) => s.NewConnections = v);
        binding.Option(new[] { "--json" }, "Output JSON.", null, s => s.Json, (s, v) => s.Json = v);
        binding.SetAction((context, settings) => new DnsBenchmarkCommand().ExecuteAsync(settings, context.CancellationToken));
        return command;
    }
}
