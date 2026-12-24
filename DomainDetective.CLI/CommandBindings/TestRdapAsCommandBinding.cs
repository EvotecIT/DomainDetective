namespace DomainDetective.CLI;

internal static partial class CommandBindings {
    internal static Command CreateTestRdapAs() {
        var command = new Command("TestRDAP-AS", "Query RDAP information for an autonomous system.") { Group = "Registration and routing" };
        command.Examples.Add(new CommandExample("DomainDetective TestRDAP-AS AS65536"));
        var binding = new CommandBinding<TestRdapAsSettings>(command);
        binding.Argument<string>("asn", "Autonomous system number.", required: true, (s, v) => s.Asn = v);
        binding.SetAction((context, settings) => new TestRdapAsCommand().ExecuteAsync(settings, context.CancellationToken));
        return command;
    }
}
