using DomainDetective.CLI.Commands;

namespace DomainDetective.CLI;

internal static partial class CommandBindings {
    internal static Command CreateRunsList() {
        var command = new Command("RunsList", "List recent artifact runs (reads index.jsonl).") { Group = "Import and history" };
        command.Examples.Add(new CommandExample("DomainDetective RunsList --subject example.com"));
        command.Examples.Add(new CommandExample("DomainDetective RunsList --count 5"));
        var binding = new CommandBinding<RunsListCommand.Settings>(command);
        binding.Option(new[] { "--artifacts-dir" }, "Artifacts root directory (defaults to ./artifacts)", "path", s => s.ArtifactsDir, (s, v) => s.ArtifactsDir = v);
        binding.Option(new[] { "--subject" }, "Subject filter (domain/URL)", "subject", s => s.Subject, (s, v) => s.Subject = v);
        binding.Option(new[] { "--count", "-n" }, "Maximum runs to list.", "n", s => s.Count, (s, v) => s.Count = v);
        binding.Option(new[] { "--json" }, "Output JSON instead of a table.", null, s => s.Json, (s, v) => s.Json = v);
        binding.SetAction((context, settings) => new RunsListCommand().ExecuteAsync(settings, context.CancellationToken));
        return command;
    }
}
