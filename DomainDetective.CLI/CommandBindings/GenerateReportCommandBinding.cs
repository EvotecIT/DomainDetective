using DomainDetective.CLI.Commands;

namespace DomainDetective.CLI;

internal static partial class CommandBindings {
    /// <param name="run">What to do with the settings; the command itself when omitted.</param>
    internal static Command CreateGenerateReport(Func<GenerateReportCommand.Settings, CancellationToken, Task<int>>? run = null) {
        var command = new Command("report", "Generate assessment reports (HTML, Word, PDF, Excel, Markdown, JSON).") { Group = "Scan and report" };
        command.Alias("GenerateReport");
        command.Examples.Add(new CommandExample("DomainDetective report example.com --format html"));
        command.Examples.Add(new CommandExample("DomainDetective report example.com --format word,pdf --store-path ./Store"));
        command.Examples.Add(new CommandExample("DomainDetective report example.com --format html --format pdf --theme dark"));
        var binding = new CommandBinding<GenerateReportCommand.Settings>(command);
        binding.Argument<string>("domain", "Domain to analyze.", required: true, (s, v) => s.Domain = v);
        binding.Option(new[] { "--format", "--report", "-f" }, "Report formats: html, json, word, pdf, excel, markdown, markdownhtml. Repeat the flag or separate formats with commas.", "format", s => s.Formats, (s, v) => s.Formats = v);
        binding.Option(new[] { "--output", "-o" }, "Output file path.", "path", s => s.OutputPath, (s, v) => s.OutputPath = v);
        binding.Option(new[] { "--save-result" }, "Also keep the result as JSON, so a later one can be compared with it.", "path", s => s.ResultPath, (s, v) => s.ResultPath = v);
        binding.Option(new[] { "--template", "-t" }, "Assessment template. Only default is supported; document and executive are retired.", "template", s => s.Template, (s, v) => s.Template = v);
        binding.Option(new[] { "--theme" }, "HTML theme (system, light, dark). Include HTML to use light or dark in a combined export.", "theme", s => s.Theme, (s, v) => s.Theme = v);
        binding.Option(new[] { "--open" }, "Open generated reports in their associated application.", null, s => s.OpenInBrowser, (s, v) => s.OpenInBrowser = v);
        binding.Option(new[] { "--technical" }, "Assessment reports include technical details; false is unsupported.", null, s => s.IncludeTechnical, (s, v) => s.IncludeTechnical = v);
        binding.Option(new[] { "--recommendations" }, "Assessment reports include recommendations; false is unsupported.", null, s => s.IncludeRecommendations, (s, v) => s.IncludeRecommendations = v);
        binding.Option(new[] { "--store", "--store-path" }, "Optional time-series store root path (adds DMARC Aggregate / TLS-RPT Reports / Registration drift sections when available)", "path", s => s.StorePath, (s, v) => s.StorePath = v);
        binding.Option(new[] { "--dns-trace" }, "Include authoritative DNS trace section (can be slow)", null, s => s.IncludeDnsTrace, (s, v) => s.IncludeDnsTrace = v);
        binding.Option(new[] { "--dns-propagation", "--dns-prop" }, "Include DNS propagation section (multi-resolver global visibility; can be slow)", null, s => s.IncludeDnsPropagation, (s, v) => s.IncludeDnsPropagation = v);
        binding.Option(new[] { "--dns-endpoint" }, "Primary DNS endpoint used for resolver queries.", "endpoint", s => s.DnsEndpoint, (s, v) => s.DnsEndpoint = v);
        binding.Option(new[] { "--dns-endpoints" }, "Optional list of DNS endpoints to use (multi-resolver). Use multiple flags or comma-separated values.", "endpoints", s => s.DnsEndpoints, (s, v) => s.DnsEndpoints = v);
        binding.Option(new[] { "--dns-strategy" }, "Strategy used when multiple DNS endpoints are provided.", "strategy", s => s.MultiResolverStrategy, (s, v) => s.MultiResolverStrategy = v);
        binding.Option(new[] { "--dns-endpoints-parallelism" }, "Maximum number of resolvers to query in parallel (null = all)", "n", s => s.MultiResolverMaxParallelism, (s, v) => s.MultiResolverMaxParallelism = v);
        run ??= new GenerateReportCommand().ExecuteAsync;
        binding.SetAction((context, settings) => run(settings, context.CancellationToken));
        return command;
    }
}
