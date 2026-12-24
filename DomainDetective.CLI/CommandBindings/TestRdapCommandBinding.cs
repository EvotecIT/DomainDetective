namespace DomainDetective.CLI;

internal static partial class CommandBindings {
    internal static Command CreateTestRdap() {
        var command = new Command("TestRDAP", "Query RDAP registration information.") { Group = "Registration and routing" };
        command.Examples.Add(new CommandExample("DomainDetective TestRDAP example.com"));
        var binding = new CommandBinding<TestRdapSettings>(command);
        binding.Argument<string>("domain", "Domain to query.", required: true, (s, v) => s.Domain = v);
        binding.SetAction((context, settings) => new TestRdapCommand().ExecuteAsync(settings, context.CancellationToken));
        return command;
    }
}
