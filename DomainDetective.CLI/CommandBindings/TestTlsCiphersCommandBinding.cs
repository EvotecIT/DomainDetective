namespace DomainDetective.CLI;

internal static partial class CommandBindings {
    internal static Command CreateTestTlsCiphers() {
        var command = new Command("TestTlsCiphers", "List every TLS version and cipher suite a server accepts.") { Group = "DNS and network" };
        command.Examples.Add(new CommandExample("DomainDetective TestTlsCiphers example.com"));
        command.Examples.Add(new CommandExample("DomainDetective TestTlsCiphers mail.example.com --port 993"));
        var binding = new CommandBinding<TestTlsCiphersSettings>(command);
        binding.Argument<string>("host", "Host name to check.", required: true, (s, v) => s.Host = v);
        binding.Option(new[] { "--port" }, "TLS port.", "port", s => s.Port, (s, v) => s.Port = v);
        binding.SetAction((context, settings) => new TestTlsCiphersCommand().ExecuteAsync(settings, context.CancellationToken));
        return command;
    }
}
