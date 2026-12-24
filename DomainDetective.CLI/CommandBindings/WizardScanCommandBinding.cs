namespace DomainDetective.CLI;

internal static partial class CommandBindings {
    internal static Command CreateWizardScan() {
        var command = new Command("wizard", "Scan a domain, with questions first when asked for.") { Group = "Scan and report" };
        command.Alias("WizardScan");
        command.Alias("scan");
        command.Examples.Add(new CommandExample("DomainDetective wizard --domain example.com --full"));
        command.Examples.Add(new CommandExample("DomainDetective wizard --domain example.com --quick --output json"));
        command.Examples.Add(new CommandExample("DomainDetective wizard --domain example.com"));
        var binding = new CommandBinding<WizardScanSettings>(command);
        binding.Option(new[] { "--domain" }, "Domain to scan.", "domain", s => s.Domain, (s, v) => s.Domain = v);
        binding.Option(new[] { "--quick" }, "Check DNS and email policy only.", null, s => s.Quick, (s, v) => s.Quick = v);
        binding.Option(new[] { "--full" }, "Check everything, including blocklists, routing and registration.", null, s => s.Full, (s, v) => s.Full = v);
        binding.Option(new[] { "--output" }, "Where results go.", "fmt", s => s.Output, (s, v) => s.Output = v).AcceptOnly("console", "json", "html");
        binding.Option(new[] { "--out" }, "File for JSON or HTML output.", "path", s => s.Out, (s, v) => s.Out = v);
        // Accepted for scripts that still pass it; the colors follow the terminal now.
        command.Add(new Option<bool>("--matrix") { Hidden = true });
        binding.Option(new[] { "--active-mail-probes" }, "Connect to the mail servers to test encryption and relaying.", null, s => s.ActiveMailProbes, (s, v) => s.ActiveMailProbes = v);
        binding.Option(new[] { "--details" }, "How much to show in the console.", "level", s => s.Details, (s, v) => s.Details = v).AcceptOnly("summary", "standard", "advanced");
        binding.Option(new[] { "--interactive" }, "Ask what to scan.", null, s => s.Interactive, (s, v) => s.Interactive = v);
        binding.Option(new[] { "--persona" }, "Narration style; other than business it turns narration on.", "kind", s => s.Persona, (s, v) => s.Persona = v).AcceptOnly("business", "funny", "geek", "noir", "pirate");
        binding.Option(new[] { "--persona-live" }, "Tell findings while the scan runs.", null, s => s.PersonaLive, (s, v) => s.PersonaLive = v);
        binding.Option(new[] { "--persona-verbose" }, "Tell every step while the scan runs.", null, s => s.PersonaVerbose, (s, v) => s.PersonaVerbose = v);
        binding.Option(new[] { "--pause-exit" }, "Ask what to do next instead of ending.", null, s => s.PauseExit, (s, v) => s.PauseExit = v);
        binding.Option(new[] { "--simple-ui" }, "Leave out the live progress area.", null, s => s.SimpleUi, (s, v) => s.SimpleUi = v);
        binding.Option(new[] { "--live-ui" }, "Show the live progress area (the default).", null, s => s.LiveUi, (s, v) => s.LiveUi = v);
        binding.SetAction((context, settings) => new WizardScanCommand().ExecuteAsync(settings, context.CancellationToken), s => s.Validate());
        return command;
    }
}
