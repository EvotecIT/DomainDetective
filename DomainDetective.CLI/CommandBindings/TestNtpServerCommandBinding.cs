namespace DomainDetective.CLI;

internal static partial class CommandBindings {
    internal static Command CreateTestNtpServer() {
        var command = new Command("TestNtpServer", "Query NTP server for clock offset.") { Group = "DNS and network" };
        command.Examples.Add(new CommandExample("DomainDetective TestNtpServer --builtin Pool"));
        command.Examples.Add(new CommandExample("DomainDetective TestNtpServer example.com --format html"));
        command.Examples.Add(new CommandExample("DomainDetective TestNtpServer example.com --format word,pdf --store-path ./Store"));
        command.Examples.Add(new CommandExample("DomainDetective TestNtpServer example.com --format html --format pdf --theme dark"));
        var binding = new CommandBinding<TestNtpServerSettings>(command);
        binding.Argument<string>("server", "Custom NTP server to query.", required: false, (s, v) => s.Server = v);
        binding.Option(new[] { "--builtin" }, "Built-in server selection.", "builtin", s => s.Builtin, (s, v) => s.Builtin = v);
        binding.Option(new[] { "--port" }, "NTP port number.", "port", s => s.Port, (s, v) => s.Port = v);
        binding.SetAction((context, settings) => new TestNtpServerCommand().ExecuteAsync(settings, context.CancellationToken));
        return command;
    }
}
