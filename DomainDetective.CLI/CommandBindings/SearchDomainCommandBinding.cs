namespace DomainDetective.CLI;

internal static partial class CommandBindings {
    internal static Command CreateSearchDomain() {
        var command = new Command("SearchDomain", "Search for available domains.") { Group = "Domain names" };
        command.Examples.Add(new CommandExample("DomainDetective SearchDomain mykeyword"));
        var binding = new CommandBinding<SearchDomainSettings>(command);
        binding.ListArgument<string>("keywords", "Keywords used to generate domains.", required: true, (s, v) => s.Keywords = v.ToArray());
        binding.Option(new[] { "--prefixes" }, "Optional prefix list.", "prefixes", s => s.Prefixes, (s, v) => s.Prefixes = v);
        binding.Option(new[] { "--suffixes" }, "Optional suffix list.", "suffixes", s => s.Suffixes, (s, v) => s.Suffixes = v);
        binding.Option(new[] { "--tlds" }, "TLDs to use.", "tlds", s => s.Tlds, (s, v) => s.Tlds = v);
        binding.Option(new[] { "--preset" }, "TLD preset name.", "preset", s => s.Preset, (s, v) => s.Preset = v);
        binding.Option(new[] { "--output" }, "Output format: text, json, json-stream, json-array.", "fmt", s => s.Output, (s, v) => s.Output = v);
        binding.Option(new[] { "--min-length" }, "Minimum length for the domain label.", "n", s => s.MinLength, (s, v) => s.MinLength = v);
        binding.Option(new[] { "--max-length" }, "Maximum length for the domain label.", "n", s => s.MaxLength, (s, v) => s.MaxLength = v);
        binding.Option(new[] { "--concurrency" }, "Number of concurrent RDAP requests.", "n", s => s.Concurrency, (s, v) => s.Concurrency = v);
        binding.SetAction((context, settings) => new SearchDomainCommand().ExecuteAsync(settings, context.CancellationToken));
        return command;
    }
}
