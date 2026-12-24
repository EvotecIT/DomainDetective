namespace DomainDetective.CLI;

internal static partial class CommandBindings {
    internal static Command CreateAnalyzeArc() {
        var command = new Command("AnalyzeARC", "Analyze ARC headers.") { Group = "Email" };
        command.Examples.Add(new CommandExample("DomainDetective AnalyzeARC --file ./headers.txt --json"));
        var binding = new CommandBinding<AnalyzeArcSettings>(command);
        binding.Option(new[] { "--file" }, "Optional file containing the message header.", "path", s => s.File, (s, v) => s.File = v);
        binding.Option(new[] { "--header" }, "Message header text.", "value", s => s.Header, (s, v) => s.Header = v);
        binding.Option(new[] { "--json" }, "Output JSON results.", null, s => s.Json, (s, v) => s.Json = v);
        binding.SetAction((context, settings) => Task.FromResult(new AnalyzeArcCommand().Execute(settings, context.CancellationToken)));
        return command;
    }
}
