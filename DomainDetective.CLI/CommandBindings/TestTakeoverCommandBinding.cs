namespace DomainDetective.CLI;

internal static partial class CommandBindings {
    internal static Command CreateTestTakeover() {
        var command = new Command("TestTakeover", "Check whether others can take over a subdomain through its CNAME.") { Group = "DNS and network" };
        command.Examples.Add(new CommandExample("DomainDetective TestTakeover shop.example.com"));
        var binding = new CommandBinding<TestTakeoverSettings>(command);
        binding.Argument<string>("name", "Name to check, usually a subdomain.", required: true, (s, v) => s.Name = v);
        binding.SetAction((context, settings) => new TestTakeoverCommand().ExecuteAsync(settings, context.CancellationToken));
        return command;
    }
}
