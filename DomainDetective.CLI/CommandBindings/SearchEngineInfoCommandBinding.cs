namespace DomainDetective.CLI;

internal static partial class CommandBindings {
    internal static Command CreateSearchEngineInfo() {
        var command = new Command("SearchEngineInfo", "Query search engine APIs.") { Group = "Domain names" };
        command.Examples.Add(new CommandExample("DomainDetective SearchEngineInfo example --engine google"));
        var binding = new CommandBinding<SearchEngineInfoSettings>(command);
        binding.Argument<string>("query", "Search query.", required: true, (s, v) => s.Query = v);
        binding.Option(new[] { "--engine" }, "Search engine to use: google or bing.", "engine", s => s.Engine, (s, v) => s.Engine = v).AcceptOnly("google", "bing");
        binding.Option(new[] { "--google-key" }, "Google API key.", "key", s => s.GoogleApiKey, (s, v) => s.GoogleApiKey = v);
        binding.Option(new[] { "--google-cx" }, "Google search engine identifier.", "cx", s => s.GoogleCx, (s, v) => s.GoogleCx = v);
        binding.Option(new[] { "--google-endpoint" }, "Google API endpoint.", "url", s => s.GoogleEndpoint, (s, v) => s.GoogleEndpoint = v);
        binding.Option(new[] { "--bing-key" }, "Bing API key.", "key", s => s.BingApiKey, (s, v) => s.BingApiKey = v);
        binding.Option(new[] { "--bing-endpoint" }, "Bing API endpoint.", "url", s => s.BingEndpoint, (s, v) => s.BingEndpoint = v);
        binding.SetAction((context, settings) => new SearchEngineInfoCommand().ExecuteAsync(settings, context.CancellationToken));
        return command;
    }
}
