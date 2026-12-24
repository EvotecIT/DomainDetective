namespace DomainDetective.CLI;

internal static partial class CommandBindings {
    internal static Command CreateTestRdapNameserver() {
        var command = new Command("TestRDAP-NS", "Query RDAP information for a nameserver.") { Group = "Registration and routing" };
        command.Examples.Add(new CommandExample("DomainDetective TestRDAP-NS ns1.example.com"));
        var binding = new CommandBinding<TestRdapNameserverSettings>(command);
        binding.Argument<string>("host", "Nameserver host name.", required: true, (s, v) => s.Host = v);
        binding.SetAction((context, settings) => new TestRdapNameserverCommand().ExecuteAsync(settings, context.CancellationToken));
        return command;
    }
}
