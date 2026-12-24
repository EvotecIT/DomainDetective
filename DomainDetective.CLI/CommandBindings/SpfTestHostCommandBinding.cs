namespace DomainDetective.CLI;

internal static partial class CommandBindings {
    internal static Command CreateSpfTestHost() {
        var command = new Command("SpfTestHost", "Evaluate an IP/sender/HELO against SPF policy.") { Group = "Email" };
        command.Examples.Add(new CommandExample("DomainDetective SpfTestHost example.com --ip 192.0.2.10"));
        command.Examples.Add(new CommandExample("DomainDetective SpfTestHost example.com --ip 192.0.2.10 --sender postmaster@example.com --json"));
        var binding = new CommandBinding<SpfTestHostSettings>(command);
        binding.Argument<string>("domain", "Domain to evaluate.", required: true, (s, v) => s.Domain = v);
        binding.Option(new[] { "--ip" }, "IPv4/IPv6 address to test.", "ip", s => s.Ip, (s, v) => s.Ip = v);
        binding.Option(new[] { "--sender" }, "Sender address for macro expansion.", "sender", s => s.Sender, (s, v) => s.Sender = v);
        binding.Option(new[] { "--helo" }, "HELO/EHLO domain for macro expansion.", "helo", s => s.Helo, (s, v) => s.Helo = v);
        binding.Option(new[] { "--json" }, "Emit JSON output.", null, s => s.Json, (s, v) => s.Json = v);
        binding.SetAction((context, settings) => new SpfTestHostCommand().ExecuteAsync(settings, context.CancellationToken));
        return command;
    }
}
