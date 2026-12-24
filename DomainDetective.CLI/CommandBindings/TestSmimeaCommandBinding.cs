namespace DomainDetective.CLI;

internal static partial class CommandBindings {
    internal static Command CreateTestSmimea() {
        var command = new Command("TestSMIMEA", "Query SMIMEA record for an email address.") { Group = "Email" };
        command.Examples.Add(new CommandExample("DomainDetective TestSMIMEA user@example.com"));
        var binding = new CommandBinding<TestSmimeaSettings>(command);
        binding.Argument<string>("email", "Email address to test.", required: true, (s, v) => s.Email = v);
        binding.SetAction((context, settings) => new TestSmimeaCommand().ExecuteAsync(settings, context.CancellationToken));
        return command;
    }
}
