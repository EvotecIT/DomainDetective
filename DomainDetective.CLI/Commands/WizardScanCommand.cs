using DomainDetective.CLI.Wizard;

namespace DomainDetective.CLI;

/// <summary>Settings for a scan.</summary>
internal sealed class WizardScanSettings {
    public string Domain { get; set; } = string.Empty;
    public bool Quick { get; set; }
    public bool Full { get; set; }
    public string Output { get; set; } = "console";
    public string? Out { get; set; }
    public bool ActiveMailProbes { get; set; }
    public string Details { get; set; } = "standard";
    public bool Interactive { get; set; }
    public string Persona { get; set; } = "business";
    public bool PersonaLive { get; set; }
    public bool PersonaVerbose { get; set; }
    public bool PauseExit { get; set; }
    public bool SimpleUi { get; set; }
    public bool LiveUi { get; set; }

    /// <summary>What is wrong with the settings, or null.</summary>
    internal string? Validate() {
        if (!Interactive && string.IsNullOrWhiteSpace(Domain)) {
            return "Name the domain to scan with --domain, or answer the questions with --interactive.";
        }
        if (Quick && Full) {
            return "Use either --quick or --full.";
        }
        return SimpleUi && LiveUi ? "Use either --simple-ui or --live-ui." : null;
    }
}

/// <summary>Scans a domain, with questions first when asked for.</summary>
internal sealed partial class WizardScanCommand {
    public async Task<int> ExecuteAsync(WizardScanSettings settings, CancellationToken cancellationToken) {
        int exitCode = ExitCode.Success;
        if (settings.Interactive) {
            Terminal.Write(new Logo("DomainDetective", "DNS, email, web and certificate checks"));
        }
        while (true) {
            HealthCheckType[]? checks = settings.Interactive ? AskWhatToScan(settings, cancellationToken) : null;
            string domain = CliHelpers.ToAscii(settings.Domain.Trim()).ToLowerInvariant();
            var wizard = new DomainWizard(new WizardOptions {
                Domain = domain,
                Mode = settings.Full ? ScanMode.Full : settings.Quick ? ScanMode.Quick : ScanMode.Default,
                Output = settings.Output.ToLowerInvariant(),
                Out = settings.Out,
                ActiveMailProbes = settings.ActiveMailProbes,
                Details = settings.Details,
                Checks = checks,
                Persona = settings.Persona,
                PersonaLive = settings.PersonaLive || !settings.Persona.Equals("business", StringComparison.OrdinalIgnoreCase),
                PersonaVerbose = settings.PersonaVerbose,
                DisableLive = settings.SimpleUi
            });
            using (DomainHealthCheck health = await wizard.RunAsync(cancellationToken).ConfigureAwait(false)) {
                RecentDomains.Add(domain);
                exitCode = Math.Max(exitCode, await WriteScanOutputsAsync(health, wizard.Options, domain, cancellationToken).ConfigureAwait(false));
            }
            if (!(settings.Interactive || settings.PauseExit) || !CliOutput.IsInteractive) {
                return exitCode;
            }
            bool again = new SelectPrompt<string>("What next?", new[] {
                new Choice("again", "Scan another domain"), new Choice("exit", "Exit")
            }).Show(cancellationToken: cancellationToken) == "again";
            if (!again) {
                return exitCode;
            }
            settings.Interactive = true;
        }
    }

    /// <summary>Asks for the domain, the checks and the output, and returns the checks when they were picked one by one.</summary>
    private static HealthCheckType[]? AskWhatToScan(WizardScanSettings settings, CancellationToken cancellationToken) {
        settings.Domain = AskDomain(settings.Domain, cancellationToken);
        string mode = new SelectPrompt<string>("What should be checked?", new[] {
            new Choice("quick", "Quick") { Description = "DNS and email policy" },
            new Choice("default", "Standard") { Description = "Quick, plus website and certificate" },
            new Choice("full", "Full") { Description = "Standard, plus blocklists, routing and registration" },
            new Choice("custom", "Custom") { Description = "Pick the checks" }
        }) { Default = "default" }.Show(cancellationToken: cancellationToken);
        settings.Quick = mode == "quick";
        settings.Full = mode == "full";
        HealthCheckType[]? checks = null;
        if (mode == "custom") {
            IReadOnlyDictionary<HealthCheckType, string> groups = GetSelectableChecks();
            checks = new MultiSelectPrompt<HealthCheckType>("Checks", groups.Keys, DescribeCheck, type => groups[type]) {
                Minimum = 1
            }.Show(cancellationToken: cancellationToken).ToArray();
            settings.ActiveMailProbes = false;
        } else {
            settings.ActiveMailProbes = new ConfirmPrompt("Connect to the mail servers to test encryption and relaying?", settings.ActiveMailProbes)
                .Show(cancellationToken: cancellationToken);
        }
        settings.Output = new SelectPrompt<string>("Where should the results go?", new[] {
            new Choice("console", "This window"), new Choice("html", "HTML file"), new Choice("json", "JSON file")
        }) { Default = settings.Output.ToLowerInvariant() }.Show(cancellationToken: cancellationToken);
        if (settings.Output == "json") {
            settings.Out = new TextPrompt("File name") { Required = true, Default = settings.Out ?? settings.Domain + ".json" }
                .Show(cancellationToken: cancellationToken);
        } else if (settings.Output == "console") {
            settings.Details = new SelectPrompt<string>("How much detail?", new[] {
                new Choice("standard", "Report") { Description = "Score, what to fix first and every check" },
                new Choice("summary", "One line per check"),
                new Choice("advanced", "Everything") { Description = "Report, then all collected data" }
            }) { Default = settings.Details.ToLowerInvariant() }.Show(cancellationToken: cancellationToken);
        }
        return checks;
    }

    /// <summary>Every check that can run against a domain, with the stage it belongs to.</summary>
    internal static IReadOnlyDictionary<HealthCheckType, string> GetSelectableChecks() {
        var plan = DomainWizard.BuildPlan(new WizardOptions { Domain = "example.com", Mode = ScanMode.Full, ActiveMailProbes = true });
        var groups = new Dictionary<HealthCheckType, string>();
        foreach (var stage in plan.Stages) {
            foreach (HealthCheckType type in stage.Types.Where(DomainHealthCheck.SupportsDomainVerification)) {
                groups.TryAdd(type, stage.Title);
            }
        }
        foreach (HealthCheckType type in Enum.GetValues<HealthCheckType>().Where(DomainHealthCheck.SupportsDomainVerification)) {
            groups.TryAdd(type, "Other");
        }
        return groups;
    }

    private static string AskDomain(string current, CancellationToken cancellationToken) {
        const string Other = "";
        List<string> recent = RecentDomains.Load().Take(10).ToList();
        if (recent.Count > 0) {
            string picked = new SelectPrompt<string>("Domain", recent.Select(static domain => new Choice(domain, domain))
                .Append(new Choice(Other, "Another domain"))).Show(cancellationToken: cancellationToken);
            if (picked != Other) {
                return picked;
            }
        }
        var prompt = new TextPrompt("Domain") { Placeholder = "example.com", Required = true, Validator = ValidateDomain };
        if (current.Length > 0) {
            prompt.Default = current;
        }
        return prompt.Show(cancellationToken: cancellationToken).Trim();
    }

    private static string? ValidateDomain(string input) {
        string domain = input.Trim();
        if (domain.Contains('/') || domain.StartsWith("http", StringComparison.OrdinalIgnoreCase) && domain.Contains(':')) {
            return "Enter a domain such as example.com, not a URL.";
        }
        return domain.Contains('.') ? null : "A domain has at least one dot, such as example.com.";
    }

    private static string DescribeCheck(HealthCheckType check) =>
        DomainHealthCheck.GetCheckDescription(check) is { } description ? $"{check}: {description.Summary}" : check.ToString();
}
