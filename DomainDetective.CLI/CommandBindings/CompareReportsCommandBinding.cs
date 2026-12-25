using DomainDetective.CLI.Commands;

namespace DomainDetective.CLI;

internal static partial class CommandBindings {
    internal static Command CreateCompareReports() {
        var command = new Command("compare", "Show what changed between two saved results.") { Group = "Scan and report" };
        command.Examples.Add(new CommandExample("DomainDetective report example.com --save-result today.json"));
        command.Examples.Add(new CommandExample("DomainDetective compare last-week.json today.json"));
        command.Examples.Add(new CommandExample("DomainDetective compare last-week.json today.json --html changes.html --fail-on-worse"));
        var binding = new CommandBinding<CompareReportsCommand.Settings>(command);
        binding.Argument<string>("previous", "Earlier result, saved with report --save-result.", required: true, (s, v) => s.Previous = v);
        binding.Argument<string>("current", "Later result.", required: true, (s, v) => s.Current = v);
        binding.Option(new[] { "--json" }, "Output JSON instead of the view.", null, s => s.Json, (s, v) => s.Json = v);
        binding.Option(new[] { "--html" }, "Also write the later result as an HTML report, with a page of changes.", "path", s => s.HtmlPath, (s, v) => s.HtmlPath = v);
        binding.Option(new[] { "--fail-on-worse" }, "Exit with code 1 when something got worse.", null, s => s.FailOnWorse, (s, v) => s.FailOnWorse = v);
        binding.SetAction((context, settings) => new CompareReportsCommand().ExecuteAsync(settings, context.CancellationToken));
        return command;
    }
}
