namespace DomainDetective.CLI;

internal static partial class CommandBindings {
    internal static Command CreateSuggestDomain() {
        var command = new Command("SuggestDomain", "Suggest available domains.") { Group = "Domain names" };
        command.Examples.Add(new CommandExample("DomainDetective SuggestDomain example.com"));
        var binding = new CommandBinding<SuggestDomainSettings>(command);
        binding.Argument<string>("domain", "Domain to check.", required: true, (s, v) => s.Domain = v);
        binding.SetAction((context, settings) => new SuggestDomainCommand().ExecuteAsync(settings, context.CancellationToken));
        return command;
    }
}
