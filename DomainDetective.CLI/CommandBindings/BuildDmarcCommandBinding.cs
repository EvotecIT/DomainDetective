namespace DomainDetective.CLI;

internal static partial class CommandBindings {
    internal static Command CreateBuildDmarc() {
        var command = new Command("BuildDmarcRecord", "Interactively build a DMARC record.") { Group = "Email" };
        command.Examples.Add(new CommandExample("DomainDetective BuildDmarcRecord"));
        command.SetAction(context => Task.FromResult(new BuildDmarcCommand().Execute(context.CancellationToken)));
        return command;
    }
}
