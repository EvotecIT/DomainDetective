namespace DomainDetective.CLI;

internal static partial class CommandBindings {
    internal static Command CreateTestRdapEntity() {
        var command = new Command("TestRDAP-Entity", "Query RDAP information for an entity.") { Group = "Registration and routing" };
        command.Examples.Add(new CommandExample("DomainDetective TestRDAP-Entity ABC123"));
        var binding = new CommandBinding<TestRdapEntitySettings>(command);
        binding.Argument<string>("handle", "Entity handle.", required: true, (s, v) => s.Handle = v);
        binding.SetAction((context, settings) => new TestRdapEntityCommand().ExecuteAsync(settings, context.CancellationToken));
        return command;
    }
}
