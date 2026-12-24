using DomainDetective.Reports.Console;
using System;
using System.Collections.Generic;
using System.Linq;
using System.Runtime.ExceptionServices;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace DomainDetective.CLI;

internal static partial class CommandUtilities {
    /// <summary>Renders every collected domain run before returning the first batch failure to the command.</summary>
    internal static int WriteBatchResults(IReadOnlyList<DomainHealthCheckRun> runs, HealthCheckType[] checks,
        bool checkHttp, bool checkWeb, bool checkTakeover, bool autodiscoverEndpoints, bool outputJson, bool summaryOnly, bool unicodeOutput, bool details = false, bool browse = false, CancellationToken cancellationToken = default) {
        ExceptionDispatchInfo? failure = null;
        foreach (var run in runs) {
            if (run.Error != null) { failure ??= ExceptionDispatchInfo.Capture(run.Error); }
            var hc = run.HealthCheck;
            if (outputJson) {
                // Keep JSON output machine-readable, including a factory failure with no analysis instance.
                if (hc != null) {
                    var json = JsonNode.Parse(hc.ToJson())!.AsObject();
                    json["DomainName"] = run.DomainName;
                    Console.WriteLine(json.ToJsonString(DomainDetective.Helpers.JsonOptions.Default));
                } else {
                    Console.WriteLine(JsonSerializer.Serialize(new {
                        DomainName = run.DomainName, VerificationCompleted = false, VerificationError = run.Error?.Message
                    }));
                }
                continue;
            }
            if (run.Error != null) {
                CliOutput.Warning($"Scan incomplete for {run.DomainName}: {run.Error.Message}");
            }
            if (hc == null) { continue; }
            if (summaryOnly) {
                CliOutput.Line($"Summary for {run.DomainName}");
                OutputFormatters.FormatAsSelectedSummary(hc, hc.VerificationRequestedChecks.ToArray(), hc.VerificationCompletedChecks.ToHashSet());
            }
        }
        // Each JSON document already names its failure, so the exit code is enough.
        if (outputJson) { return failure == null ? 0 : 1; }
        if (!summaryOnly) {
            SecurityReportView.Write(runs.Where(static run => run.HealthCheck != null).Select(static run => run.HealthCheck!), browse, details, unicodeOutput, cancellationToken);
            foreach (var run in runs) {
                if (run.HealthCheck != null) {
                    if (details) { WriteCertificateChain(run.DomainName, run.HealthCheck); }
                    WriteRequestedExtras(run.DomainName, run.HealthCheck, checkHttp, checkTakeover, autodiscoverEndpoints, unicodeOutput);
                }
            }
        }
        WriteChromeP256Summary(runs);
        WriteRenewalCadenceSummary(runs);
        WritePostQuantumSummary(runs);
        failure?.Throw();
        return 0;
    }

    private static void WriteCertificateChain(string domain, DomainHealthCheck hc) {
        if (OutputFormatters.HasCompletedCheck(hc, HealthCheckType.CERT) || OutputFormatters.HasCompletedCheck(hc, HealthCheckType.WEBSITE)) {
            CliHelpers.ShowCertificateChainTable($"Certificate chain for {domain}", hc.CertificateAnalysis);
        }
    }

    /// <summary>Shows evidence that has its own option and is not one of the checks in the report.</summary>
    private static void WriteRequestedExtras(string domain, DomainHealthCheck hc, bool checkHttp, bool checkTakeover, bool autodiscoverEndpoints, bool unicodeOutput) {
        string name = unicodeOutput ? CliHelpers.ToUnicode(domain) : domain;
        if (autodiscoverEndpoints && hc.VerificationCompletedChecks.Contains(HealthCheckType.AUTODISCOVER)) {
            Terminal.Write(EvidenceConsoleView.Build(name, hc.AutodiscoverHttpAnalysis.Endpoints));
        }
        bool Finished(string title, bool? completed) {
            if (completed == false) { CliOutput.Warning($"{title}: Incomplete; collected evidence may be partial."); }
            return completed == true || !hc.VerificationCompleted.HasValue;
        }
        if (checkHttp && Finished($"Plain HTTP for {name}", hc.VerificationPlainHttpCompleted)) {
            SecurityReportView.WriteCheck(DomainDetective.Views.Converters.Convert(hc.PlainHttpAnalysis), $"http://{name}");
        }
        if (checkTakeover && Finished($"Takeover risk for {name}", hc.VerificationTakeoverCompleted)) {
            Terminal.Write(EvidenceConsoleView.Build(name, hc.TakeoverCnameAnalysis));
        }
    }
}
