namespace DomainDetective.CLI;

internal static partial class CommandBindings {
    internal static Command CreateTestRpki() {
        var command = new Command("TestRPKI", "Validate RPKI origins for domain IPs.") { Group = "Registration and routing" };
        command.Examples.Add(new CommandExample("DomainDetective TestRPKI example.com"));
        var binding = new CommandBinding<TestRpkiSettings>(command);
        binding.Argument<string>("domain", "Domain to query.", required: true, (s, v) => s.Domain = v);
        binding.SetAction((context, settings) => new TestRpkiCommand().ExecuteAsync(settings, context.CancellationToken));
        return command;
    }
}
