using DomainDetective.CLI;
using DomainDetective.Helpers;
using DomainDetective.TimeSeries.Registration;
using System;
using System.Diagnostics.CodeAnalysis;
using System.Text.Json;
using System.Threading.Tasks;

namespace DomainDetective.CLI.Commands;

/// <summary>
/// Settings for <see cref="ImportRegistrationSnapshotCommand"/>.
/// </summary>
internal sealed class ImportRegistrationSnapshotSettings {
    /// <summary>Domain to query.</summary>
    public string Domain { get; set; } = string.Empty;

    /// <summary>Root directory for snapshot storage.</summary>
    public string StorePath { get; set; } = string.Empty;

    /// <summary>Skip RDAP query (use WHOIS only).</summary>
    public bool SkipRdap { get; set; }

    /// <summary>Skip WHOIS query (use RDAP only).</summary>
    public bool SkipWhois { get; set; }

    /// <summary>WHOIS timeout in seconds (default 30).</summary>
    public int WhoisTimeoutSeconds { get; set; } = 30;

    /// <summary>Output JSON instead of a console summary.</summary>
    public bool Json { get; set; }
}

/// <summary>
/// Captures a unified WHOIS/RDAP registration snapshot and stores it in a time-series store.
/// </summary>
internal sealed class ImportRegistrationSnapshotCommand {
    [RequiresUnreferencedCode("Calls System.Text.Json.JsonSerializer.Serialize<TValue>(TValue, JsonSerializerOptions)")]
    [RequiresDynamicCode("Calls System.Text.Json.JsonSerializer.Serialize<TValue>(TValue, JsonSerializerOptions)")]
    public async Task<int> ExecuteAsync(ImportRegistrationSnapshotSettings settings, CancellationToken cancellationToken) {
        if (settings == null) {
            throw new ArgumentNullException(nameof(settings));
        }

        var domain = CliHelpers.ToAscii(settings.Domain);
        if (string.IsNullOrWhiteSpace(domain)) {
            CliOutput.Error("<domain> is required.");
            return ExitCode.Usage;
        }
        if (string.IsNullOrWhiteSpace(settings.StorePath)) {
            CliOutput.Error("--store-path is required.");
            return ExitCode.Usage;
        }
        if (settings.WhoisTimeoutSeconds < 1 || settings.WhoisTimeoutSeconds > 600) {
            CliOutput.Error("--whois-timeout-seconds must be between 1 and 600.");
            return ExitCode.Usage;
        }

        var logger = new InternalLogger(false);
        var healthCheck = new DomainHealthCheck(internalLogger: logger);
        healthCheck.WhoisAnalysis.Timeout = TimeSpan.FromSeconds(settings.WhoisTimeoutSeconds);

        RdapAnalysis? rdap = null;
        WhoisAnalysis? whois = null;
        int failures = 0;

        if (!settings.SkipRdap) {
            try {
                await healthCheck.QueryRDAP(domain, cancellationToken);
                rdap = healthCheck.RdapAnalysis;
            } catch (Exception ex) when (ex is not OperationCanceledException || !cancellationToken.IsCancellationRequested) {
                failures++;
                CliOutput.Warning($"RDAP query failed: {ex.Message}");
            }
        }

        if (!settings.SkipWhois) {
            try {
                await healthCheck.CheckWHOIS(domain, cancellationToken);
                whois = healthCheck.WhoisAnalysis;
            } catch (Exception ex) when (ex is not OperationCanceledException || !cancellationToken.IsCancellationRequested) {
                failures++;
                CliOutput.Warning($"WHOIS query failed: {ex.Message}");
            }
        }

        if (rdap == null && whois == null) {
            CliOutput.Error(failures == 0 ? "Nothing to query: --skip-rdap and --skip-whois were both given." : $"No registration data for {domain}; no snapshot was saved.");
            return failures == 0 ? ExitCode.Usage : ExitCode.Failure;
        }

        // A snapshot with one source missing is still useful, but the run is reported as failed.
        int exitCode = failures == 0 ? ExitCode.Success : ExitCode.Failure;
        var snapshot = RegistrationSnapshotBuilder.Build(domain, rdap, whois);
        var store = new RegistrationTimeSeriesStore(settings.StorePath);
        var path = store.SaveSnapshot(snapshot);

        if (settings.Json) {
            var json = JsonSerializer.Serialize(snapshot, JsonOptions.Default);
            Console.WriteLine(json);
            return exitCode;
        }

        CliOutput.Success($"Saved registration snapshot for {domain} to {path}");
        return exitCode;
    }
}
