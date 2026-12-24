namespace DomainDetective.CLI;

internal static partial class CommandBindings {
    internal static Command CreateTestRdapIp() {
        var command = new Command("TestRDAP-IP", "Query RDAP information for an IP.") { Group = "Registration and routing" };
        command.Examples.Add(new CommandExample("DomainDetective TestRDAP-IP 192.0.2.1"));
        var binding = new CommandBinding<TestRdapIpSettings>(command);
        binding.Argument<string>("ip", "IP address or range.", required: true, (s, v) => s.Ip = v);
        binding.SetAction((context, settings) => new TestRdapIpCommand().ExecuteAsync(settings, context.CancellationToken));
        return command;
    }
}
