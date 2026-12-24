using DomainDetective.CLI.Commands;

namespace DomainDetective.CLI;

internal static partial class CommandBindings {
    internal static Command CreateRunsOpen() {
        var command = new Command("RunsOpen", "Open most recent run directory or scan.json.") { Group = "Import and history" };
        command.Examples.Add(new CommandExample("DomainDetective RunsOpen --subject example.com"));
        command.Examples.Add(new CommandExample("DomainDetective RunsOpen --dir /path/to/run"));
        var binding = new CommandBinding<RunsOpenCommand.Settings>(command);
        binding.Option(new[] { "--artifacts-dir" }, "Artifacts root directory (defaults to ./artifacts)", "path", s => s.ArtifactsDir, (s, v) => s.ArtifactsDir = v);
        binding.Option(new[] { "--subject" }, "Subject (domain/URL) to open last run for.", "subject", s => s.Subject, (s, v) => s.Subject = v);
        binding.Option(new[] { "--dir" }, "Run directory to open (overrides subject lookup)", "path", s => s.RunDirectory, (s, v) => s.RunDirectory = v);
        binding.SetAction((context, settings) => new RunsOpenCommand().ExecuteAsync(settings, context.CancellationToken));
        return command;
    }
}
