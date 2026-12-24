using System.Collections.Concurrent;
using ConsoleMonster.Live;

namespace DomainDetective.CLI.Wizard;

public enum ScanMode { Default, Quick, Full }

public sealed class WizardOptions {
    public required string Domain { get; init; }
    public ScanMode Mode { get; init; } = ScanMode.Default; // quick|default|full
    public string Output { get; init; } = "console"; // console|json|html
    public string? Out { get; init; }
    public bool ActiveMailProbes { get; init; }
    public string Details { get; init; } = "standard"; // summary|standard|advanced
    public HealthCheckType[]? Checks { get; init; }
    public string Persona { get; init; } = "business"; // business|funny|geek|noir|pirate
    public bool PersonaLive { get; init; }
    public bool PersonaVerbose { get; init; }
    public bool DisableLive { get; init; } // no live progress area
}

/// <summary>Runs a scan with live progress and shows its results.</summary>
public sealed partial class DomainWizard {
    public WizardOptions Options { get; }
    public DomainWizard(WizardOptions options) => Options = options;

    public async Task<DomainHealthCheck> RunAsync(CancellationToken ct = default) {
        var logger = new InternalLogger();
        var health = new DomainHealthCheck(internalLogger: logger) { Progress = false, Verbose = false };
        try {
            return await RunCoreAsync(health, logger, ct).ConfigureAwait(false);
        } catch {
            health.Dispose();
            throw;
        }
    }

    private async Task<DomainHealthCheck> RunCoreAsync(DomainHealthCheck health, InternalLogger logger, CancellationToken ct) {
        var (stages, plan) = BuildPlan(Options);
        if (Options.Output != "console") {
            await RunPlanAsync(health, logger, plan, ct).ConfigureAwait(false);
            return health;
        }

        Exception? failure;
        using (CliOutput.UseProgressTarget()) {
            failure = await RunWithProgressAsync(health, logger, stages, plan, ct).ConfigureAwait(false);
        }
        if (failure != null) {
            CliOutput.Warning($"Scan incomplete for {Options.Domain}: {failure.Message}");
        }
        WriteResults(health, plan);
        return health;
    }

    /// <summary>
    /// Runs the plan. A check that fails after the scan started is returned instead of thrown: Verify has drained every
    /// phase it started, so what was collected is kept and shown as an incomplete scan.
    /// </summary>
    private async Task<Exception?> RunPlanAsync(DomainHealthCheck health, InternalLogger logger, HealthCheckType[] plan, CancellationToken ct) {
        bool started = false;
        void Started(object? sender, LogEventArgs e) => started |= e.ProgressActivity == "HealthCheck";
        logger.OnProgressMessage += Started;
        try {
            await health.Verify(Options.Domain, plan, cancellationToken: ct, useDefaultChecksWhenEmpty: false).ConfigureAwait(false);
            return null;
        } catch (Exception ex) when (started && !ct.IsCancellationRequested && ex is not OutOfMemoryException) {
            return ex;
        } finally {
            logger.OnProgressMessage -= Started;
            ct.ThrowIfCancellationRequested();
        }
    }

    private async Task<Exception?> RunWithProgressAsync(DomainHealthCheck health, InternalLogger logger,
        List<(string Title, HealthCheckType[] Types, bool Enabled)> stages, HealthCheckType[] plan, CancellationToken ct) {
        var lanes = new Lanes { Transient = true };
        var stageOf = new Dictionary<HealthCheckType, string>();
        foreach (var stage in stages.Where(static stage => stage.Enabled)) {
            lanes.Add(stage.Title, stage.Title, stage.Types.Length);
            foreach (HealthCheckType type in stage.Types) {
                stageOf[type] = stage.Title;
            }
        }
        if (Options.DisableLive) {
            using IDisposable narration = Narrate(logger, static line => Terminal.WriteMarkupLine(line));
            return await RunPlanAsync(health, logger, plan, ct).ConfigureAwait(false);
        }

        // The application's own Ctrl+C handling cancels ct; the session only draws.
        using var session = new LiveSession(lanes, new LiveSessionOptions {
            Mode = LiveMode.Inline, PrintFinalState = false, HandleCancelKey = false, StreamHeartbeat = TimeSpan.Zero
        });
        LanesHandle handle = lanes.Handle(session);
        PersonaKind persona = PersonaFormatter.Parse(Options.Persona);
        var started = new ConcurrentDictionary<string, byte>();
        var finished = new ConcurrentDictionary<HealthCheckType, byte>();
        void Progressed(object? sender, LogEventArgs e) {
            if (e.ProgressActivity != "HealthCheck" || !Enum.TryParse(e.ProgressCurrentOperation, true, out HealthCheckType type)
                || !stageOf.TryGetValue(type, out string? stage)) {
                return;
            }
            if (started.TryAdd(stage, 0)) {
                handle.Start(stage);
            }
            handle.Detail(stage, Markup.Escape($"{PersonaLexicon.StepVerb(persona, type.ToString())} {type}"));
            if (health.VerificationCompletedChecks.Contains(type) && finished.TryAdd(type, 0)) {
                handle.Advance(stage);
            }
        }
        logger.OnProgressMessage += Progressed;
        session.Start();
        try {
            using IDisposable narration = Narrate(logger, line => session.WriteOutside(() => Terminal.WriteMarkupLine(line)));
            Exception? failure = await RunPlanAsync(health, logger, plan, ct).ConfigureAwait(false);
            foreach (var stage in stages.Where(static stage => stage.Enabled)) {
                handle.Complete(stage.Title, stage.Types.All(health.VerificationCompletedChecks.Contains) ? StatusKind.Pass : StatusKind.Warn);
            }
            return failure;
        } finally {
            logger.OnProgressMessage -= Progressed;
            session.Stop();
        }
    }

    /// <summary>Tells findings as they are logged, when narration was asked for.</summary>
    private IDisposable Narrate(InternalLogger logger, Action<string> write) {
        if (!Options.PersonaLive && !Options.PersonaVerbose) {
            return new Narration(static () => { });
        }
        PersonaKind persona = PersonaFormatter.Parse(Options.Persona);
        EventHandler<LogEventArgs> Teller(AssessmentSeverity severity) => (_, e) => {
            // Findings carry a code; the rest are steps of the scan.
            if (string.IsNullOrWhiteSpace(e.Code) && !Options.PersonaVerbose) {
                return;
            }
            write(PersonaFormatter.Format(new Assessment {
                Severity = severity,
                Category = string.IsNullOrWhiteSpace(e.Code) ? string.Empty : e.Code.Split('.')[0],
                Code = e.Code,
                Message = e.FullMessage
            }, persona));
        };
        EventHandler<LogEventArgs> warnings = Teller(AssessmentSeverity.Warning);
        EventHandler<LogEventArgs> information = Teller(AssessmentSeverity.Info);
        logger.OnWarningMessage += warnings;
        logger.OnInformationMessage += information;
        if (Options.PersonaVerbose) {
            logger.OnVerboseMessage += information;
        }
        return new Narration(() => {
            logger.OnWarningMessage -= warnings;
            logger.OnInformationMessage -= information;
            logger.OnVerboseMessage -= information;
        });
    }

    private void WriteResults(DomainHealthCheck health, HealthCheckType[] plan) {
        if (Options.Details.Equals("summary", StringComparison.OrdinalIgnoreCase)) {
            OutputFormatters.FormatAsSelectedSummary(health, plan, health.VerificationCompletedChecks.ToHashSet());
            return;
        }
        SecurityReportView.Write(new[] { health });
        WriteMailProviders(health);
        if (!Options.Details.Equals("advanced", StringComparison.OrdinalIgnoreCase)) {
            return;
        }
        var analyses = health.GetAnalysisMap();
        foreach (HealthCheckType check in plan) {
            if (!OutputFormatters.HasCompletedCheck(health, check)) {
                CliOutput.Warning($"{check}: Incomplete; collected evidence may be partial.");
            } else if (analyses.TryGetValue(check, out object? analysis) && analysis != null) {
                CliHelpers.ShowPropertiesTable($"{check} for {Options.Domain}", analysis);
            }
        }
    }

    private static void WriteMailProviders(DomainHealthCheck health) {
        var match = health.EmailProviderMatch;
        if (match?.Primary == null) {
            return;
        }
        var values = new KeyValueList().Value("Mailboxes", match.Primary.DisplayName);
        string gateways = string.Join(", ", (match.Gateways ?? new()).Select(static provider => provider.DisplayName).Distinct());
        string senders = string.Join(", ", (match.OutboundSenders ?? new()).Select(static provider => provider.DisplayName).Distinct());
        if (gateways.Length > 0) {
            values.Value("Gateways", gateways);
        }
        if (senders.Length > 0) {
            values.Value("Also sends", senders);
        }
        CliOutput.WriteSummary("Mail providers", values);
    }

    private sealed class Narration(Action stop) : IDisposable {
        public void Dispose() => stop();
    }
}
