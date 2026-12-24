using DomainDetective.Reports.Console;
using DomainDetective.Helpers;
using System;
using System.Diagnostics.CodeAnalysis;
using System.IO;
using System.Linq;
using System.Text;
using System.Text.Json;
using System.Threading.Tasks;


namespace DomainDetective.CLI.Commands;

/// <summary>
/// Displays endpoint-level certificate risk posture from persisted inventory snapshots.
/// </summary>
internal sealed class CertificateInventoryRiskCommand {
    [RequiresUnreferencedCode("Calls System.Text.Json.JsonSerializer.Serialize<TValue>(TValue, JsonSerializerOptions)")]
    [RequiresDynamicCode("Calls System.Text.Json.JsonSerializer.Serialize<TValue>(TValue, JsonSerializerOptions)")]
    public Task<int> ExecuteAsync(CertificateInventoryRiskSettings settings, CancellationToken cancellationToken) {
        if (settings == null) {
            throw new ArgumentNullException(nameof(settings));
        }

        if (settings.MaxEndpoints < 0) {
            CliOutput.Error("--max-endpoints must be 0 or greater.");
            return Task.FromResult(ExitCode.Usage);
        }
        if (settings.ExpiringWithinDays < 0) {
            CliOutput.Error("--expiring-within-days must be 0 or greater.");
            return Task.FromResult(ExitCode.Usage);
        }
        if (settings.CriticalExpiringWithinDays < 0) {
            CliOutput.Error("--critical-expiring-within-days must be 0 or greater.");
            return Task.FromResult(ExitCode.Usage);
        }
        if (settings.CriticalExpiringWithinDays > settings.ExpiringWithinDays) {
            CliOutput.Error("--critical-expiring-within-days cannot be greater than --expiring-within-days.");
            return Task.FromResult(ExitCode.Usage);
        }
        if (settings.PortEquals.HasValue && (settings.PortEquals.Value <= 0 || settings.PortEquals.Value > 65535)) {
            CliOutput.Error("--port must be between 1 and 65535.");
            return Task.FromResult(ExitCode.Usage);
        }
        if (settings.ScoreMin.HasValue && (settings.ScoreMin.Value < 0 || settings.ScoreMin.Value > 100)) {
            CliOutput.Error("--score-min must be between 0 and 100.");
            return Task.FromResult(ExitCode.Usage);
        }
        if (settings.ScoreMax.HasValue && (settings.ScoreMax.Value < 0 || settings.ScoreMax.Value > 100)) {
            CliOutput.Error("--score-max must be between 0 and 100.");
            return Task.FromResult(ExitCode.Usage);
        }
        if (settings.ScoreMin.HasValue && settings.ScoreMax.HasValue && settings.ScoreMin.Value > settings.ScoreMax.Value) {
            CliOutput.Error("--score-min cannot be greater than --score-max.");
            return Task.FromResult(ExitCode.Usage);
        }
        if (settings.ReasonCountMin.HasValue && settings.ReasonCountMin.Value < 0) {
            CliOutput.Error("--reason-count-min must be 0 or greater.");
            return Task.FromResult(ExitCode.Usage);
        }
        if (settings.ReasonCountMax.HasValue && settings.ReasonCountMax.Value < 0) {
            CliOutput.Error("--reason-count-max must be 0 or greater.");
            return Task.FromResult(ExitCode.Usage);
        }
        if (settings.ReasonCountMin.HasValue && settings.ReasonCountMax.HasValue && settings.ReasonCountMin.Value > settings.ReasonCountMax.Value) {
            CliOutput.Error("--reason-count-min cannot be greater than --reason-count-max.");
            return Task.FromResult(ExitCode.Usage);
        }
        if (settings.ReuseEndpointCountMin.HasValue && settings.ReuseEndpointCountMin.Value < 1) {
            CliOutput.Error("--reuse-endpoint-min must be 1 or greater.");
            return Task.FromResult(ExitCode.Usage);
        }
        if (settings.ReuseEndpointCountMax.HasValue && settings.ReuseEndpointCountMax.Value < 1) {
            CliOutput.Error("--reuse-endpoint-max must be 1 or greater.");
            return Task.FromResult(ExitCode.Usage);
        }
        if (settings.ReuseEndpointCountMin.HasValue && settings.ReuseEndpointCountMax.HasValue && settings.ReuseEndpointCountMin.Value > settings.ReuseEndpointCountMax.Value) {
            CliOutput.Error("--reuse-endpoint-min cannot be greater than --reuse-endpoint-max.");
            return Task.FromResult(ExitCode.Usage);
        }
        if (settings.ReuseCrossServiceOnly && settings.ReuseSingleServiceOnly) {
            CliOutput.Error("--reuse-cross-service-only cannot be combined with --reuse-single-service-only.");
            return Task.FromResult(ExitCode.Usage);
        }
        if (settings.ReuseServiceCountMin.HasValue && settings.ReuseServiceCountMin.Value < 1) {
            CliOutput.Error("--reuse-service-min must be 1 or greater.");
            return Task.FromResult(ExitCode.Usage);
        }
        if (settings.ReuseServiceCountMax.HasValue && settings.ReuseServiceCountMax.Value < 1) {
            CliOutput.Error("--reuse-service-max must be 1 or greater.");
            return Task.FromResult(ExitCode.Usage);
        }
        if (settings.ReuseServiceCountMin.HasValue && settings.ReuseServiceCountMax.HasValue && settings.ReuseServiceCountMin.Value > settings.ReuseServiceCountMax.Value) {
            CliOutput.Error("--reuse-service-min cannot be greater than --reuse-service-max.");
            return Task.FromResult(ExitCode.Usage);
        }
        if (settings.ReusePortCountMin.HasValue && settings.ReusePortCountMin.Value < 1) {
            CliOutput.Error("--reuse-port-min must be 1 or greater.");
            return Task.FromResult(ExitCode.Usage);
        }
        if (settings.ReusePortCountMax.HasValue && settings.ReusePortCountMax.Value < 1) {
            CliOutput.Error("--reuse-port-max must be 1 or greater.");
            return Task.FromResult(ExitCode.Usage);
        }
        if (settings.ReusePortCountMin.HasValue && settings.ReusePortCountMax.HasValue && settings.ReusePortCountMin.Value > settings.ReusePortCountMax.Value) {
            CliOutput.Error("--reuse-port-min cannot be greater than --reuse-port-max.");
            return Task.FromResult(ExitCode.Usage);
        }
        if (settings.ReuseCrossPortOnly && settings.ReuseSinglePortOnly) {
            CliOutput.Error("--reuse-cross-port-only cannot be combined with --reuse-single-port-only.");
            return Task.FromResult(ExitCode.Usage);
        }
        if (settings.ChainLengthMin.HasValue && settings.ChainLengthMin.Value < 0) {
            CliOutput.Error("--chain-length-min must be 0 or greater.");
            return Task.FromResult(ExitCode.Usage);
        }
        if (settings.ChainLengthMax.HasValue && settings.ChainLengthMax.Value < 0) {
            CliOutput.Error("--chain-length-max must be 0 or greater.");
            return Task.FromResult(ExitCode.Usage);
        }
        if (settings.ChainLengthMin.HasValue && settings.ChainLengthMax.HasValue && settings.ChainLengthMin.Value > settings.ChainLengthMax.Value) {
            CliOutput.Error("--chain-length-min cannot be greater than --chain-length-max.");
            return Task.FromResult(ExitCode.Usage);
        }
        if (settings.IntermediateCountMin.HasValue && settings.IntermediateCountMin.Value < 0) {
            CliOutput.Error("--intermediate-count-min must be 0 or greater.");
            return Task.FromResult(ExitCode.Usage);
        }
        if (settings.IntermediateCountMax.HasValue && settings.IntermediateCountMax.Value < 0) {
            CliOutput.Error("--intermediate-count-max must be 0 or greater.");
            return Task.FromResult(ExitCode.Usage);
        }
        if (settings.IntermediateCountMin.HasValue && settings.IntermediateCountMax.HasValue && settings.IntermediateCountMin.Value > settings.IntermediateCountMax.Value) {
            CliOutput.Error("--intermediate-count-min cannot be greater than --intermediate-count-max.");
            return Task.FromResult(ExitCode.Usage);
        }
        if (settings.CtObservedOnly && settings.CtMissingOnly) {
            CliOutput.Error("--ct-observed-only cannot be combined with --ct-missing-only.");
            return Task.FromResult(ExitCode.Usage);
        }
        if (settings.ChainCompleteOnly && settings.ChainIncompleteOnly) {
            CliOutput.Error("--chain-complete-only cannot be combined with --chain-incomplete-only.");
            return Task.FromResult(ExitCode.Usage);
        }
        if (settings.ReachableOnly && settings.UnreachableOnly) {
            CliOutput.Error("--reachable-only cannot be combined with --unreachable-only.");
            return Task.FromResult(ExitCode.Usage);
        }
        if (settings.HostnameMatchOnly && settings.HostnameMismatchOnly) {
            CliOutput.Error("--hostname-match-only cannot be combined with --hostname-mismatch-only.");
            return Task.FromResult(ExitCode.Usage);
        }
        if (settings.SelfSignedOnly && settings.CaSignedOnly) {
            CliOutput.Error("--self-signed-only cannot be combined with --ca-signed-only.");
            return Task.FromResult(ExitCode.Usage);
        }
        if (settings.WeakKeyOnly && settings.StrongKeyOnly) {
            CliOutput.Error("--weak-key-only cannot be combined with --strong-key-only.");
            return Task.FromResult(ExitCode.Usage);
        }
        if (settings.Sha1SignatureOnly && settings.NonSha1SignatureOnly) {
            CliOutput.Error("--sha1-signature-only cannot be combined with --non-sha1-signature-only.");
            return Task.FromResult(ExitCode.Usage);
        }
        if (settings.ExpiredOnly && settings.NotExpiredOnly) {
            CliOutput.Error("--expired-only cannot be combined with --not-expired-only.");
            return Task.FromResult(ExitCode.Usage);
        }
        if (settings.NotYetValidOnly && settings.AlreadyValidOnly) {
            CliOutput.Error("--not-yet-valid-only cannot be combined with --already-valid-only.");
            return Task.FromResult(ExitCode.Usage);
        }
        if (settings.CurrentlyValidOnly && settings.CurrentlyInvalidOnly) {
            CliOutput.Error("--currently-valid-only cannot be combined with --currently-invalid-only.");
            return Task.FromResult(ExitCode.Usage);
        }
        if (settings.DaysToExpireMin.HasValue && settings.DaysToExpireMax.HasValue && settings.DaysToExpireMin.Value > settings.DaysToExpireMax.Value) {
            CliOutput.Error("--days-to-expire-min cannot be greater than --days-to-expire-max.");
            return Task.FromResult(ExitCode.Usage);
        }
        if (settings.DaysUntilValidMin.HasValue && settings.DaysUntilValidMin.Value < 0) {
            CliOutput.Error("--days-until-valid-min must be 0 or greater.");
            return Task.FromResult(ExitCode.Usage);
        }
        if (settings.DaysUntilValidMax.HasValue && settings.DaysUntilValidMax.Value < 0) {
            CliOutput.Error("--days-until-valid-max must be 0 or greater.");
            return Task.FromResult(ExitCode.Usage);
        }
        if (settings.DaysUntilValidMin.HasValue && settings.DaysUntilValidMax.HasValue && settings.DaysUntilValidMin.Value > settings.DaysUntilValidMax.Value) {
            CliOutput.Error("--days-until-valid-min cannot be greater than --days-until-valid-max.");
            return Task.FromResult(ExitCode.Usage);
        }
        if (settings.KnownCaOnly && settings.UnknownCaOnly) {
            CliOutput.Error("--known-ca-only cannot be combined with --unknown-ca-only.");
            return Task.FromResult(ExitCode.Usage);
        }
        if (settings.KnownRootCaOnly && settings.UnknownRootCaOnly) {
            CliOutput.Error("--known-root-ca-only cannot be combined with --unknown-root-ca-only.");
            return Task.FromResult(ExitCode.Usage);
        }
        var normalizedMinimumSeverity = settings.MinimumSeverity;
        if (!string.IsNullOrWhiteSpace(settings.MinimumSeverity)) {
            if (!CertificateInventoryRiskAnalyzer.TryResolveMinimumSeverity(settings.MinimumSeverity, out _, out var normalized)) {
                CliOutput.Error($"--minimum-severity must be one of: {CertificateInventoryRiskAnalyzer.MinimumSeverityAcceptedValues}.");
                return Task.FromResult(ExitCode.Usage);
            }

            // Validate early for user-friendly CLI messaging; analyzer validates again for API callers.
            normalizedMinimumSeverity = normalized;
        }
        var normalizedRiskProfile = settings.RiskProfile;
        if (!string.IsNullOrWhiteSpace(settings.RiskProfile)) {
            if (!CertificateInventoryRiskAnalyzer.TryResolveRiskProfile(settings.RiskProfile, out var normalized)) {
                CliOutput.Error($"--risk-profile must be one of: {CertificateInventoryRiskAnalyzer.RiskProfileAcceptedValues}.");
                return Task.FromResult(ExitCode.Usage);
            }

            normalizedRiskProfile = normalized;
        }

        var cacheDirectory = CertificateInventoryCommandHelpers.ResolveCacheDirectory(settings.CacheDirectory);
        var monitor = new CertificateMonitor {
            CacheDirectory = cacheDirectory,
            PersistInventorySnapshots = false
        };

        var risk = monitor.BuildInventoryRisk(
            sinceUtc: CertificateInventoryCommandHelpers.ToUtc(settings.SinceUtc),
            includeNoRisk: settings.IncludeHealthy,
            expiringWithinDays: settings.ExpiringWithinDays,
            criticalExpiringWithinDays: settings.CriticalExpiringWithinDays,
            maxEndpoints: settings.MaxEndpoints,
            minimumSeverity: normalizedMinimumSeverity,
            scoreMin: settings.ScoreMin,
            scoreMax: settings.ScoreMax,
            reasonCountMin: settings.ReasonCountMin,
            reasonCountMax: settings.ReasonCountMax,
            certificateReuseEndpointCountMin: settings.ReuseEndpointCountMin,
            certificateReuseEndpointCountMax: settings.ReuseEndpointCountMax,
            certificateReuseCrossServiceOnly: settings.ReuseCrossServiceOnly ? true : settings.ReuseSingleServiceOnly ? false : null,
            certificateReuseDistinctServiceCountMin: settings.ReuseServiceCountMin,
            certificateReuseDistinctServiceCountMax: settings.ReuseServiceCountMax,
            certificateReuseDistinctPortCountMin: settings.ReusePortCountMin,
            certificateReuseDistinctPortCountMax: settings.ReusePortCountMax,
            certificateReuseCrossPortOnly: settings.ReuseCrossPortOnly ? true : settings.ReuseSinglePortOnly ? false : null,
            riskProfile: normalizedRiskProfile,
            reasonContains: settings.ReasonContains,
            reasonAnyOf: settings.ReasonAnyOf,
            reasonAllOf: settings.ReasonAllOf,
            issuerContains: settings.IssuerContains,
            issuerContainsAnyOf: settings.IssuerContainsAnyOf,
            issuerContainsAllOf: settings.IssuerContainsAllOf,
            rootIssuerContains: settings.RootIssuerContains,
            rootIssuerContainsAnyOf: settings.RootIssuerContainsAnyOf,
            rootIssuerContainsAllOf: settings.RootIssuerContainsAllOf,
            authorityFamilyEquals: settings.AuthorityFamilyEquals,
            rootAuthorityFamilyEquals: settings.RootAuthorityFamilyEquals,
            ctSourceContains: settings.CtSourceContains,
            ctTemplateErrorContains: settings.CtTemplateErrorContains,
            chainSourceContains: settings.ChainSourceContains,
            thumbprintEquals: settings.ThumbprintEquals,
            rootThumbprintEquals: settings.RootThumbprintEquals,
            serialNumberEquals: settings.SerialNumberEquals,
            hostContains: settings.HostContains,
            serviceEquals: settings.ServiceEquals,
            portEquals: settings.PortEquals,
            chainLengthMin: settings.ChainLengthMin,
            chainLengthMax: settings.ChainLengthMax,
            intermediateCountMin: settings.IntermediateCountMin,
            intermediateCountMax: settings.IntermediateCountMax,
            ctObservedOnly: settings.CtObservedOnly ? true : settings.CtMissingOnly ? false : null,
            chainCompleteOnly: settings.ChainCompleteOnly ? true : settings.ChainIncompleteOnly ? false : null,
            reachableOnly: settings.ReachableOnly ? true : settings.UnreachableOnly ? false : null,
            hostnameMatchOnly: settings.HostnameMatchOnly ? true : settings.HostnameMismatchOnly ? false : null,
            selfSignedOnly: settings.SelfSignedOnly ? true : settings.CaSignedOnly ? false : null,
            weakKeyOnly: settings.WeakKeyOnly ? true : settings.StrongKeyOnly ? false : null,
            sha1SignatureOnly: settings.Sha1SignatureOnly ? true : settings.NonSha1SignatureOnly ? false : null,
            expiredOnly: settings.ExpiredOnly ? true : settings.NotExpiredOnly ? false : null,
            notYetValidOnly: settings.NotYetValidOnly ? true : settings.AlreadyValidOnly ? false : null,
            currentlyValidOnly: settings.CurrentlyValidOnly ? true : settings.CurrentlyInvalidOnly ? false : null,
            daysToExpireMin: settings.DaysToExpireMin,
            daysToExpireMax: settings.DaysToExpireMax,
            daysUntilValidMin: settings.DaysUntilValidMin,
            daysUntilValidMax: settings.DaysUntilValidMax,
            knownAuthorityOnly: settings.KnownCaOnly ? true : settings.UnknownCaOnly ? false : null,
            knownRootAuthorityOnly: settings.KnownRootCaOnly ? true : settings.UnknownRootCaOnly ? false : null,
            authenticationProfileEquals: settings.AuthenticationProfileEquals,
            serverAuthOnly: settings.ServerAuthOnly,
            clientAuthOnly: settings.ClientAuthOnly,
            secureEmailOnly: settings.SecureEmailOnly);

        if (!string.IsNullOrWhiteSpace(settings.CsvPath)) {
            try {
                WriteCsv(risk, settings.CsvPath!);
                CliOutput.Note($"CSV written: {settings.CsvPath}");
            } catch (Exception ex) {
                CliOutput.Error($"Failed to write CSV: {ex.Message}");
                return Task.FromResult(1);
            }
        }

        if (!string.IsNullOrWhiteSpace(settings.NdjsonPath)) {
            try {
                WriteNdjson(risk, settings.NdjsonPath!);
                CliOutput.Note($"NDJSON written: {settings.NdjsonPath}");
            } catch (Exception ex) {
                CliOutput.Error($"Failed to write NDJSON: {ex.Message}");
                return Task.FromResult(1);
            }
        }

        if (settings.Json) {
            Console.WriteLine(JsonSerializer.Serialize(risk, JsonOptions.Default));
            return Task.FromResult(0);
        }

        if (risk.SnapshotCount == 0) {
            CliOutput.Warning($"No inventory snapshots found in: {cacheDirectory}");
            return Task.FromResult(0);
        }

        Terminal.Write(CertificateInventoryConsoleView.Build(risk, risk.Endpoints.Count));

        return Task.FromResult(0);
    }

    private static void WriteCsv(CertificateInventoryRiskSummary risk, string path) {
        var fullPath = Path.GetFullPath(path);
        var directory = Path.GetDirectoryName(fullPath);
        if (!string.IsNullOrWhiteSpace(directory)) {
            Directory.CreateDirectory(directory);
        }

        var sb = new StringBuilder();
        sb.AppendLine("Host,Port,Service,Score,Severity,Reasons,CertificateThumbprint,CertificateRootThumbprint,CertificateSerialNumber,Issuer,RootIssuer,AuthorityFamily,RootAuthorityFamily,NotBeforeUtc,NotAfterUtc,DaysUntilValid,DaysToExpire,Valid,Expired,NotYetValid,ChainComplete,ChainLength,IntermediateCount,HostnameMatch,IsReachable,IsSelfSigned,IsKnownCertificateAuthority,IsKnownRootCertificateAuthority,CertificateReuseEndpointCount,CertificateReuseDistinctServiceCount,CertificateReuseDistinctPortCount,AllowsServerAuthentication,AllowsClientAuthentication,AllowsSecureEmail,AuthenticationProfile,ChainSource,ChainSources,CtDiscoverySources,CtTemplateFormatErrors,WeakKey,Sha1Signature,PresentInCtLogs");
        foreach (var endpoint in risk.Endpoints) {
            sb.Append(CertificateInventoryCommandHelpers.EscapeCsv(endpoint.Host));
            sb.Append(',');
            sb.Append(endpoint.Port);
            sb.Append(',');
            sb.Append(CertificateInventoryCommandHelpers.EscapeCsv(endpoint.Service));
            sb.Append(',');
            sb.Append(endpoint.Score);
            sb.Append(',');
            sb.Append(CertificateInventoryCommandHelpers.EscapeCsv(endpoint.Severity));
            sb.Append(',');
            sb.Append(CertificateInventoryCommandHelpers.EscapeCsv(string.Join("|", endpoint.Reasons)));
            sb.Append(',');
            sb.Append(CertificateInventoryCommandHelpers.EscapeCsv(endpoint.CertificateThumbprint));
            sb.Append(',');
            sb.Append(CertificateInventoryCommandHelpers.EscapeCsv(endpoint.CertificateRootThumbprint));
            sb.Append(',');
            sb.Append(CertificateInventoryCommandHelpers.EscapeCsv(endpoint.CertificateSerialNumber));
            sb.Append(',');
            sb.Append(CertificateInventoryCommandHelpers.EscapeCsv(endpoint.Issuer));
            sb.Append(',');
            sb.Append(CertificateInventoryCommandHelpers.EscapeCsv(endpoint.RootIssuer));
            sb.Append(',');
            sb.Append(CertificateInventoryCommandHelpers.EscapeCsv(endpoint.AuthorityFamily));
            sb.Append(',');
            sb.Append(CertificateInventoryCommandHelpers.EscapeCsv(endpoint.RootAuthorityFamily));
            sb.Append(',');
            sb.Append(CertificateInventoryCommandHelpers.EscapeCsv(endpoint.NotBeforeUtc?.UtcDateTime.ToString("O") ?? string.Empty));
            sb.Append(',');
            sb.Append(CertificateInventoryCommandHelpers.EscapeCsv(endpoint.NotAfterUtc?.UtcDateTime.ToString("O") ?? string.Empty));
            sb.Append(',');
            sb.Append(endpoint.DaysUntilValid?.ToString() ?? string.Empty);
            sb.Append(',');
            sb.Append(endpoint.DaysToExpire?.ToString() ?? string.Empty);
            sb.Append(',');
            sb.Append(endpoint.Valid ? "true" : "false");
            sb.Append(',');
            sb.Append(endpoint.Expired ? "true" : "false");
            sb.Append(',');
            sb.Append(endpoint.NotYetValid ? "true" : "false");
            sb.Append(',');
            sb.Append(endpoint.ChainComplete ? "true" : "false");
            sb.Append(',');
            sb.Append(endpoint.ChainLength);
            sb.Append(',');
            sb.Append(endpoint.IntermediateCount);
            sb.Append(',');
            sb.Append(endpoint.HostnameMatch ? "true" : "false");
            sb.Append(',');
            sb.Append(endpoint.IsReachable ? "true" : "false");
            sb.Append(',');
            sb.Append(endpoint.IsSelfSigned ? "true" : "false");
            sb.Append(',');
            sb.Append(endpoint.IsKnownCertificateAuthority ? "true" : "false");
            sb.Append(',');
            sb.Append(endpoint.IsKnownRootCertificateAuthority ? "true" : "false");
            sb.Append(',');
            sb.Append(endpoint.CertificateReuseEndpointCount);
            sb.Append(',');
            sb.Append(endpoint.CertificateReuseDistinctServiceCount);
            sb.Append(',');
            sb.Append(endpoint.CertificateReuseDistinctPortCount);
            sb.Append(',');
            sb.Append(endpoint.AllowsServerAuthentication ? "true" : "false");
            sb.Append(',');
            sb.Append(endpoint.AllowsClientAuthentication ? "true" : "false");
            sb.Append(',');
            sb.Append(endpoint.AllowsSecureEmail ? "true" : "false");
            sb.Append(',');
            sb.Append(CertificateInventoryCommandHelpers.EscapeCsv(endpoint.AuthenticationProfile));
            sb.Append(',');
            sb.Append(CertificateInventoryCommandHelpers.EscapeCsv(endpoint.ChainSource));
            sb.Append(',');
            sb.Append(CertificateInventoryCommandHelpers.EscapeCsv(string.Join("|", endpoint.ChainSources)));
            sb.Append(',');
            sb.Append(CertificateInventoryCommandHelpers.EscapeCsv(string.Join("|", endpoint.CtDiscoverySources)));
            sb.Append(',');
            sb.Append(CertificateInventoryCommandHelpers.EscapeCsv(string.Join("|", endpoint.CtTemplateFormatErrors)));
            sb.Append(',');
            sb.Append(endpoint.WeakKey ? "true" : "false");
            sb.Append(',');
            sb.Append(endpoint.Sha1Signature ? "true" : "false");
            sb.Append(',');
            sb.Append(endpoint.PresentInCtLogs ? "true" : "false");
            sb.AppendLine();
        }

        CertificateInventoryCommandHelpers.WriteUtf8Text(fullPath, sb.ToString());
    }

    private static void WriteNdjson(CertificateInventoryRiskSummary risk, string path) {
        var fullPath = Path.GetFullPath(path);
        var directory = Path.GetDirectoryName(fullPath);
        if (!string.IsNullOrWhiteSpace(directory)) {
            Directory.CreateDirectory(directory);
        }

        var sb = new StringBuilder();
        foreach (var endpoint in risk.Endpoints) {
            sb.AppendLine(CertificateInventoryCommandHelpers.SerializeJsonLine(endpoint));
        }

        CertificateInventoryCommandHelpers.WriteUtf8Text(fullPath, sb.ToString());
    }

}

