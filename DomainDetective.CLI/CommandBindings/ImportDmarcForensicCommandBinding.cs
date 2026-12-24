namespace DomainDetective.CLI;

internal static partial class CommandBindings {
    internal static Command CreateImportDmarcForensic() {
        var command = new Command("ImportDmarcForensic", "Import DMARC forensic reports.") { Group = "Import and history" };
        command.Examples.Add(new CommandExample("DomainDetective ImportDmarcForensic forensic.zip"));
        var binding = new CommandBinding<ImportDmarcForensicSettings>(command);
        binding.Argument<string>("file", "Path to zipped forensic report.", required: true, (s, v) => s.File = v);
        binding.Option(new[] { "--json" }, "Output JSON results.", null, s => s.Json, (s, v) => s.Json = v);
        binding.SetAction((context, settings) => Task.FromResult(new ImportDmarcForensicCommand().Execute(settings, context.CancellationToken)));
        return command;
    }
}
