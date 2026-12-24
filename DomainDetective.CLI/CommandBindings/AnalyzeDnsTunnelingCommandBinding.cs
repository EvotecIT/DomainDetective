namespace DomainDetective.CLI;

internal static partial class CommandBindings {
    internal static Command CreateAnalyzeDnsTunneling() {
        var command = new Command("AnalyzeDnsTunneling", "Analyze DNS logs for tunneling patterns.") { Group = "DNS and network" };
        command.Examples.Add(new CommandExample("DomainDetective AnalyzeDnsTunneling --domain example.com --file dns.log"));
        var binding = new CommandBinding<AnalyzeDnsTunnelingSettings>(command);
        binding.Option(new[] { "--domain" }, "Domain to analyze.", "domain", s => s.Domain, (s, v) => s.Domain = v);
        binding.Option(new[] { "--file" }, "Log file containing DNS traffic.", "path", s => s.File, (s, v) => s.File = v);
        binding.Option(new[] { "--json" }, "Output JSON results.", null, s => s.Json, (s, v) => s.Json = v);
        binding.SetAction((context, settings) => Task.FromResult(new AnalyzeDnsTunnelingCommand().Execute(settings, context.CancellationToken)));
        return command;
    }
}
