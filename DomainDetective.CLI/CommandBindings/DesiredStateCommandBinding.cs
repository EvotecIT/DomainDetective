using DomainDetective.CLI.Commands;

namespace DomainDetective.CLI;

internal static partial class CommandBindings {
    /// <param name="run">What to do with the settings; the command itself when omitted.</param>
    internal static Command CreateDesiredState(Func<DesiredStateCommand.Settings, CancellationToken, Task<int>>? run = null) {
        var command = new Command("DesiredState", "Evaluate Desired State (custom baseline) against a domain.") { Group = "Scan and report" };
        command.Examples.Add(new CommandExample("DomainDetective DesiredState example.com --desired-state ./desired-state.json"));
        command.Examples.Add(new CommandExample("DomainDetective DesiredState example.com --desired-state ./desired-state.json --mode BestPracticesForUnspecified --format html"));
        command.Examples.Add(new CommandExample("DomainDetective DesiredState example.com --desired-state ./desired-state.json --format word --format pdf"));
        var binding = new CommandBinding<DesiredStateCommand.Settings>(command);
        binding.ListArgument<string>("domains", "Domain(s) to evaluate.", required: true, (s, v) => s.Domains = v.ToArray());
        binding.Option(new[] { "--desired-state", "--config" }, "Desired state configuration JSON path.", "path", s => s.DesiredStatePath, (s, v) => s.DesiredStatePath = v);
        binding.Option(new[] { "--mode" }, "Override desired state mode (BaselineOnly | HybridSplit | BestPracticesForUnspecified)", "mode", s => s.Mode, (s, v) => s.Mode = v);
        binding.Option(new[] { "--no-classification" }, "Skip mail classification even if overrides request it.", null, s => s.NoClassification, (s, v) => s.NoClassification = v);
        binding.Option(new[] { "--fail-fast" }, "Fail fast when evaluation throws.", null, s => s.FailFast, (s, v) => s.FailFast = v);
        binding.Option(new[] { "--log-eval-errors" }, "Log evaluation exceptions as errors instead of warnings.", null, s => s.LogEvaluationErrorsAsErrors, (s, v) => s.LogEvaluationErrorsAsErrors = v);
        binding.Option(new[] { "--json" }, "Output JSON to the console.", null, s => s.Json, (s, v) => s.Json = v);
        binding.Option(new[] { "--unicode" }, "Show output using Unicode characters.", null, s => s.Unicode, (s, v) => s.Unicode = v);
        binding.Option(new[] { "--format", "--report", "-f" }, "Export formats: html, word, pdf, excel, markdown, markdownhtml, json. Repeat the flag or separate formats with commas.", "format", s => s.Formats, (s, v) => s.Formats = v);
        binding.Option(new[] { "--output", "-o" }, "Output file path (optional; defaults to auto-generated name)", "path", s => s.OutputPath, (s, v) => s.OutputPath = v);
        binding.Option(new[] { "--open" }, "Open generated reports in their associated application.", null, s => s.OpenInBrowser, (s, v) => s.OpenInBrowser = v);
        binding.Option(new[] { "--dns-endpoint" }, "Primary DNS endpoint used for resolver queries.", "endpoint", s => s.DnsEndpoint, (s, v) => s.DnsEndpoint = v);
        binding.Option(new[] { "--dns-endpoints" }, "Optional list of DNS endpoints to use (multi-resolver). Use multiple flags or comma-separated values.", "endpoints", s => s.DnsEndpoints, (s, v) => s.DnsEndpoints = v);
        binding.Option(new[] { "--dns-strategy" }, "Strategy used when multiple DNS endpoints are provided.", "strategy", s => s.MultiResolverStrategy, (s, v) => s.MultiResolverStrategy = v);
        binding.Option(new[] { "--dns-endpoints-parallelism" }, "Maximum number of resolvers to query in parallel (null = all)", "n", s => s.MultiResolverMaxParallelism, (s, v) => s.MultiResolverMaxParallelism = v);
        run ??= new DesiredStateCommand().ExecuteAsync;
        binding.SetAction((context, settings) => run(settings, context.CancellationToken));
        return command;
    }
}
