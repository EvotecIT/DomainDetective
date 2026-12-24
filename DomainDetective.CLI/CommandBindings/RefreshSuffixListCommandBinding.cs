namespace DomainDetective.CLI;

internal static partial class CommandBindings {
    internal static Command CreateRefreshSuffixList() {
        var command = new Command("RefreshSuffixList", "Download the latest public suffix list.") { Group = "Domain names" };
        command.Examples.Add(new CommandExample("DomainDetective RefreshSuffixList --force"));
        var binding = new CommandBinding<RefreshSuffixListSettings>(command);
        binding.Option(new[] { "--force" }, "Force refresh even if cache is valid.", null, s => s.Force, (s, v) => s.Force = v);
        binding.Option(new[] { "--cache-dir" }, "Optional cache directory.", "path", s => s.CacheDirectory, (s, v) => s.CacheDirectory = v);
        binding.SetAction((context, settings) => new RefreshSuffixListCommand().ExecuteAsync(settings, context.CancellationToken));
        return command;
    }
}
