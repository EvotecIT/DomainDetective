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
            } else if (details) {
                WriteDetailedRun(run.DomainName, hc, checks, checkHttp, checkWeb, checkTakeover, autodiscoverEndpoints, unicodeOutput);
            }
        }
        // Each JSON document already names its failure, so the exit code is enough.
        if (outputJson) { return failure == null ? 0 : 1; }
        if (!summaryOnly && !details) {
            SecurityReportView.Write(runs.Where(static run => run.HealthCheck != null).Select(static run => run.HealthCheck!), browse, cancellationToken);
            foreach (var run in runs) {
                if (run.HealthCheck != null) {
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

    private static void WriteDetailedRun(string domain, DomainHealthCheck hc, HealthCheckType[] checks,
        bool checkHttp, bool checkWeb, bool checkTakeover, bool autodiscoverEndpoints, bool unicodeOutput) {
        var analysisMap = hc.GetAnalysisMap();
        foreach (var check in checks) {
            if (!OutputFormatters.HasCompletedCheck(hc, check)) {
                CliOutput.Warning($"{check} for {domain}: Incomplete; collected evidence may be partial.");
                continue;
            }
            if (!analysisMap.TryGetValue(check, out var data) || data == null) { continue; }
            var desc = DomainHealthCheck.GetCheckDescription(check);
            var header = desc != null ? $"{check} for {domain} - {desc.Summary}" : $"{check} for {domain}";
            CliHelpers.ShowPropertiesTable(header, data, unicodeOutput);
            if (data is CertificateAnalysis certificate) {
                CliHelpers.ShowCertificateChainTable($"{check} CHAIN for {domain}", certificate);
            }
        }
        if (checkWeb && OutputFormatters.HasCompletedCheck(hc, HealthCheckType.WEBSITE)) {
            CliHelpers.ShowPropertiesTable($"WEB CERT for {domain}", hc.CertificateAnalysis, unicodeOutput);
            CliHelpers.ShowCertificateChainTable($"WEB CERT CHAIN for {domain}", hc.CertificateAnalysis);
            CliHelpers.ShowPropertiesTable($"HTTPS SECURITY for {domain}", hc.HttpAnalysis, unicodeOutput);
        }
        WriteRequestedExtras(domain, hc, checkHttp, checkTakeover, autodiscoverEndpoints, unicodeOutput);
    }

    /// <summary>Shows evidence that has its own option and is not one of the checks in the report.</summary>
    private static void WriteRequestedExtras(string domain, DomainHealthCheck hc, bool checkHttp, bool checkTakeover, bool autodiscoverEndpoints, bool unicodeOutput) {
        if (autodiscoverEndpoints && hc.VerificationCompletedChecks.Contains(HealthCheckType.AUTODISCOVER)) {
            CliHelpers.ShowPropertiesTable($"AUTODISCOVER ENDPOINTS for {domain}", hc.AutodiscoverHttpAnalysis.Endpoints, unicodeOutput);
        }
        void WriteSupplemental(string title, object data, bool? completed) {
            if (completed == true || !hc.VerificationCompleted.HasValue) { CliHelpers.ShowPropertiesTable(title, data, unicodeOutput); }
            else if (completed == false) { CliOutput.Warning($"{title}: Incomplete; collected evidence may be partial."); }
        }
        if (checkHttp) { WriteSupplemental($"PLAIN HTTP for {domain}", hc.PlainHttpAnalysis, hc.VerificationPlainHttpCompleted); }
        if (checkTakeover) { WriteSupplemental($"TAKEOVER for {domain}", hc.TakeoverCnameAnalysis, hc.VerificationTakeoverCompleted); }
    }
}
