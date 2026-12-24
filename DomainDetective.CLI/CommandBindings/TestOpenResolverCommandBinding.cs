namespace DomainDetective.CLI;

internal static partial class CommandBindings {
    internal static Command CreateTestOpenResolver() {
        var command = new Command("TestOpenResolver", "Check DNS server for recursion.") { Group = "DNS and network" };
        command.Examples.Add(new CommandExample("DomainDetective TestOpenResolver 8.8.8.8"));
        var binding = new CommandBinding<TestOpenResolverSettings>(command);
        binding.Argument<string>("server", "DNS server to test.", required: true, (s, v) => s.Server = v);
        binding.Option(new[] { "--port" }, "DNS port number.", "port", s => s.Port, (s, v) => s.Port = v);
        binding.SetAction((context, settings) => new TestOpenResolverCommand().ExecuteAsync(settings, context.CancellationToken));
        return command;
    }
}
