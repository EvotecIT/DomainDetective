using DnsClientX;
using DomainDetective.Helpers;
using System;
using System.Collections.Generic;
using System.Diagnostics.CodeAnalysis;
using System.IO;
using System.Linq;
using System.Text;
using System.Text.Json;
using System.Threading.Tasks;

namespace DomainDetective.CLI.Commands;

/// <summary>
/// Settings for <see cref="CertificateInventoryCaptureCommand"/>.
/// </summary>
internal sealed class CertificateInventoryCaptureSettings {
    public string[] Domains { get; set; } = Array.Empty<string>();

    public string? DomainsFile { get; set; }

    public string? CacheDirectory { get; set; }

    public DnsEndpoint DnsEndpoint { get; set; } = DnsEndpoint.System;

    public bool NoApexHttps { get; set; }

    public bool NoWwwHttps { get; set; }

    public bool IncludeMxHttps { get; set; }

    public bool DisableMxDiscovery { get; set; }

    public bool DisableSmtpStartTls { get; set; }

    public bool DisableSubmissionStartTls { get; set; }

    public bool IncludeImapTls { get; set; }

    public bool IncludePop3Tls { get; set; }

    public bool IncludeCtSubdomains { get; set; }

    public bool VerifyCtSubdomains { get; set; }

    public int MaxCtRowsPerDomain { get; set; } = 10000;

    public int MaxCtSubdomainsPerDomain { get; set; } = 2000;

    public bool EnableNativeCtLogs { get; set; }

    public bool DisableNativeCtSharedIngestion { get; set; }

    public bool NativeCtLogOnly { get; set; }

    public bool EnablePassiveCtFallback { get; set; }

    public bool EnablePassiveCtMetadataFallback { get; set; }

    public int PassiveCtRequestTimeoutSeconds { get; set; } = 15;

    public int PassiveCtRetryCount { get; set; } = 2;

    public int PassiveCtRetryBaseDelayMilliseconds { get; set; } = 750;

    public int PassiveCtRetryMaxDelayMilliseconds { get; set; } = 15000;

    public int PassiveCtSourceCooldownSeconds { get; set; } = 60;

    public string NativeCtLogListUrl { get; set; } = "https://www.gstatic.com/ct/log_list/v3/log_list.json";

    public string[] NativeCtLogUrls { get; set; } = Array.Empty<string>();

    public int NativeCtMaxLogs { get; set; } = 12;

    public int NativeCtMaxEntriesPerLog { get; set; } = 2000;

    public int NativeCtEntryBatchSize { get; set; } = 256;

    public int NativeCtInitialBackfillEntriesPerLog { get; set; } = 2000;

    public string? NativeCtCursorStatePath { get; set; }

    public bool NativeCtIncludePendingLogs { get; set; }

    public int NativeCtRequestDelayMilliseconds { get; set; }

    public int NativeCtRequestTimeoutSeconds { get; set; } = 15;

    public int NativeCtRetryCount { get; set; } = 3;

    public int NativeCtRetryBaseDelayMilliseconds { get; set; } = 500;

    public int NativeCtRetryMaxDelayMilliseconds { get; set; } = 10000;

    public int NativeCtCircuitBreakerFailureThreshold { get; set; } = 3;

    public int NativeCtCircuitBreakerDurationSeconds { get; set; } = 600;

    public bool DisableNativeCtCatchUpMode { get; set; }

    public int NativeCtCatchUpLagThreshold { get; set; } = 50000;

    public int NativeCtCatchUpMaxEntriesPerLog { get; set; } = 20000;

    public int NativeCtCatchUpBatchSize { get; set; } = 1024;

    public string[] AdditionalEndpoints { get; set; } = Array.Empty<string>();

    public bool EnableEndpointAttribution { get; set; }

    public string ProbeVantage { get; set; } = "default";

    public string? AzureServiceTagsJsonPath { get; set; }

    public int DnsEnrichmentParallelism { get; set; } = 8;

    public int MaxMxHostsPerDomain { get; set; } = 50;

    public int MaxParallelism { get; set; } = 16;

    public int DiscoveryParallelism { get; set; } = 20;

    public int MailTimeoutSeconds { get; set; } = 15;

    public int FtpTlsTimeoutSeconds { get; set; } = 15;

    public int HttpsTimeoutSeconds { get; set; } = 30;

    public int MaxTargets { get; set; }

    public int MaxProbeStartsPerSecond { get; set; }

    public bool ReuseRecentResults { get; set; }

    public int RecentResultTtlHours { get; set; } = 24;

    public bool ReuseRecentFailures { get; set; }

    public int RecentFailureResultTtlHours { get; set; } = 1;

    public int ReprobeExpiringWithinDays { get; set; } = 14;

    public bool SkipRevocation { get; set; }

    public CertificateCtEnrichmentProfile CtProfile { get; set; } = CertificateCtEnrichmentProfile.Default;

    public bool DisableDefaultCtTemplate { get; set; }

    public string[] CtApiTemplates { get; set; } = Array.Empty<string>();

    public bool EnableCensysCtSource { get; set; }

    public string? CensysApiId { get; set; }

    public string? CensysApiSecret { get; set; }

    public string? CensysApiSecretEnv { get; set; }

    public string? CensysCtApiUrlTemplate { get; set; }

    public bool EnableShodanCtSource { get; set; }

    public string? ShodanApiKey { get; set; }

    public string? ShodanApiKeyEnv { get; set; }

    public string? ShodanCtApiUrlTemplate { get; set; }

    public bool NoPersist { get; set; }

    public bool Json { get; set; }

    public bool ShowEndpoints { get; set; }

    public string? CsvPath { get; set; }

    public string? NdjsonPath { get; set; }

    public bool FailOnWarningTargetDecisions { get; set; }
}

/// <summary>
/// Captures one certificate inventory snapshot from domains and discovered service endpoints.
/// </summary>
internal sealed class CertificateInventoryCaptureCommand {
    [RequiresUnreferencedCode("Calls System.Text.Json.JsonSerializer.Serialize<TValue>(TValue, JsonSerializerOptions)")]
    [RequiresDynamicCode("Calls System.Text.Json.JsonSerializer.Serialize<TValue>(TValue, JsonSerializerOptions)")]
    public async Task<int> ExecuteAsync(CertificateInventoryCaptureSettings settings, CancellationToken cancellationToken) {
        if (settings == null) {
            throw new ArgumentNullException(nameof(settings));
        }
        if (settings.MaxMxHostsPerDomain < 0) {
            CliOutput.Error("--mx-max-hosts must be 0 or greater.");
            return ExitCode.Usage;
        }
        if (settings.MaxParallelism < 1) {
            CliOutput.Error("--max-parallelism must be 1 or greater.");
            return ExitCode.Usage;
        }
        if (settings.DiscoveryParallelism < 1) {
            CliOutput.Error("--discovery-parallelism must be 1 or greater.");
            return ExitCode.Usage;
        }
        if (settings.MailTimeoutSeconds < 1 || settings.MailTimeoutSeconds > 300) {
            CliOutput.Error("--mail-timeout-seconds must be between 1 and 300.");
            return ExitCode.Usage;
        }
        if (settings.FtpTlsTimeoutSeconds < 1 || settings.FtpTlsTimeoutSeconds > 300) {
            CliOutput.Error("--ftps-timeout-seconds must be between 1 and 300.");
            return ExitCode.Usage;
        }
        if (settings.HttpsTimeoutSeconds < 1 || settings.HttpsTimeoutSeconds > 300) {
            CliOutput.Error("--https-timeout-seconds must be between 1 and 300.");
            return ExitCode.Usage;
        }
        if (settings.DnsEnrichmentParallelism < 1 || settings.DnsEnrichmentParallelism > 512) {
            CliOutput.Error("--dns-enrichment-parallelism must be between 1 and 512.");
            return ExitCode.Usage;
        }
        if (settings.MaxTargets < 0) {
            CliOutput.Error("--max-targets must be 0 or greater.");
            return ExitCode.Usage;
        }
        if (settings.MaxProbeStartsPerSecond < 0) {
            CliOutput.Error("--max-probe-starts-per-second must be 0 or greater.");
            return ExitCode.Usage;
        }
        if (settings.RecentResultTtlHours < 0) {
            CliOutput.Error("--recent-result-ttl-hours must be 0 or greater.");
            return ExitCode.Usage;
        }
        if (settings.RecentFailureResultTtlHours < 0) {
            CliOutput.Error("--recent-failure-result-ttl-hours must be 0 or greater.");
            return ExitCode.Usage;
        }
        if (settings.ReprobeExpiringWithinDays < 0) {
            CliOutput.Error("--reprobe-expiring-within-days must be 0 or greater.");
            return ExitCode.Usage;
        }
        if (settings.MaxCtRowsPerDomain < 0) {
            CliOutput.Error("--ct-max-rows-per-domain must be 0 or greater.");
            return ExitCode.Usage;
        }
        if (settings.MaxCtSubdomainsPerDomain < 0) {
            CliOutput.Error("--ct-max-subdomains-per-domain must be 0 or greater.");
            return ExitCode.Usage;
        }
        if (settings.NativeCtMaxLogs < 0) {
            CliOutput.Error("--native-ct-max-logs must be 0 or greater.");
            return ExitCode.Usage;
        }
        if (settings.NativeCtMaxEntriesPerLog < 0) {
            CliOutput.Error("--native-ct-max-entries-per-log must be 0 or greater.");
            return ExitCode.Usage;
        }
        if (settings.NativeCtEntryBatchSize < 1 || settings.NativeCtEntryBatchSize > 2048) {
            CliOutput.Error("--native-ct-entry-batch-size must be between 1 and 2048.");
            return ExitCode.Usage;
        }
        if (settings.NativeCtInitialBackfillEntriesPerLog < 0) {
            CliOutput.Error("--native-ct-initial-backfill-per-log must be 0 or greater.");
            return ExitCode.Usage;
        }
        if (settings.NativeCtRequestDelayMilliseconds < 0 || settings.NativeCtRequestDelayMilliseconds > 60000) {
            CliOutput.Error("--native-ct-request-delay-ms must be between 0 and 60000.");
            return ExitCode.Usage;
        }
        if (settings.NativeCtRequestTimeoutSeconds < 1 || settings.NativeCtRequestTimeoutSeconds > 300) {
            CliOutput.Error("--native-ct-request-timeout-seconds must be between 1 and 300.");
            return ExitCode.Usage;
        }
        if (settings.PassiveCtRequestTimeoutSeconds < 1 || settings.PassiveCtRequestTimeoutSeconds > 300) {
            CliOutput.Error("--passive-ct-request-timeout-seconds must be between 1 and 300.");
            return ExitCode.Usage;
        }
        if (settings.PassiveCtRetryCount < 0 || settings.PassiveCtRetryCount > 20) {
            CliOutput.Error("--passive-ct-retry-count must be between 0 and 20.");
            return ExitCode.Usage;
        }
        if (settings.PassiveCtRetryBaseDelayMilliseconds < 0 || settings.PassiveCtRetryBaseDelayMilliseconds > 60000) {
            CliOutput.Error("--passive-ct-retry-base-delay-ms must be between 0 and 60000.");
            return ExitCode.Usage;
        }
        if (settings.PassiveCtRetryMaxDelayMilliseconds < 0 || settings.PassiveCtRetryMaxDelayMilliseconds > 300000) {
            CliOutput.Error("--passive-ct-retry-max-delay-ms must be between 0 and 300000.");
            return ExitCode.Usage;
        }
        if (settings.PassiveCtSourceCooldownSeconds < 0 || settings.PassiveCtSourceCooldownSeconds > 86400) {
            CliOutput.Error("--passive-ct-source-cooldown-seconds must be between 0 and 86400.");
            return ExitCode.Usage;
        }
        if (settings.NativeCtRetryCount < 0 || settings.NativeCtRetryCount > 20) {
            CliOutput.Error("--native-ct-retry-count must be between 0 and 20.");
            return ExitCode.Usage;
        }
        if (settings.NativeCtRetryBaseDelayMilliseconds < 0 || settings.NativeCtRetryBaseDelayMilliseconds > 60000) {
            CliOutput.Error("--native-ct-retry-base-delay-ms must be between 0 and 60000.");
            return ExitCode.Usage;
        }
        if (settings.NativeCtRetryMaxDelayMilliseconds < 0 || settings.NativeCtRetryMaxDelayMilliseconds > 300000) {
            CliOutput.Error("--native-ct-retry-max-delay-ms must be between 0 and 300000.");
            return ExitCode.Usage;
        }
        if (settings.NativeCtCircuitBreakerFailureThreshold < 1 || settings.NativeCtCircuitBreakerFailureThreshold > 100) {
            CliOutput.Error("--native-ct-circuit-breaker-threshold must be between 1 and 100.");
            return ExitCode.Usage;
        }
        if (settings.NativeCtCircuitBreakerDurationSeconds < 1 || settings.NativeCtCircuitBreakerDurationSeconds > 86400) {
            CliOutput.Error("--native-ct-circuit-breaker-duration-seconds must be between 1 and 86400.");
            return ExitCode.Usage;
        }
        if (settings.NativeCtCatchUpLagThreshold < 1) {
            CliOutput.Error("--native-ct-catch-up-lag-threshold must be 1 or greater.");
            return ExitCode.Usage;
        }
        if (settings.NativeCtCatchUpMaxEntriesPerLog < 0) {
            CliOutput.Error("--native-ct-catch-up-max-entries-per-log must be 0 or greater.");
            return ExitCode.Usage;
        }
        if (settings.NativeCtCatchUpBatchSize < 1 || settings.NativeCtCatchUpBatchSize > 2048) {
            CliOutput.Error("--native-ct-catch-up-batch-size must be between 1 and 2048.");
            return ExitCode.Usage;
        }
        var censysSecret = ResolveSecret(settings.CensysApiSecret, settings.CensysApiSecretEnv);
        var shodanApiKey = ResolveSecret(settings.ShodanApiKey, settings.ShodanApiKeyEnv);

        var domains = new List<string>();
        if (settings.Domains != null && settings.Domains.Length > 0) {
            domains.AddRange(settings.Domains.Where(d => !string.IsNullOrWhiteSpace(d)).Select(d => d.Trim()));
        }
        if (!string.IsNullOrWhiteSpace(settings.DomainsFile)) {
            try {
                var path = Path.GetFullPath(settings.DomainsFile!);
                if (!File.Exists(path)) {
                    CliOutput.Error($"--domains-file not found: {settings.DomainsFile}");
                    return ExitCode.Usage;
                }
                foreach (var line in File.ReadAllLines(path)) {
                    var trimmed = line?.Trim() ?? string.Empty;
                    if (string.IsNullOrWhiteSpace(trimmed) || trimmed.StartsWith("#", StringComparison.Ordinal)) {
                        continue;
                    }
                    domains.Add(trimmed);
                }
            } catch (Exception ex) {
                CliOutput.Error($"Failed to read --domains-file: {ex.Message}");
                return 1;
            }
        }
        bool hasExplicitEndpoint = settings.AdditionalEndpoints != null && settings.AdditionalEndpoints.Any(endpoint => !string.IsNullOrWhiteSpace(endpoint));
        if (domains.Count == 0 && !hasExplicitEndpoint) {
            CliOutput.Error("Provide at least one domain or --endpoint.");
            return ExitCode.Usage;
        }

        var options = new CertificateInventoryCaptureOptions {
            CacheDirectory = CertificateInventoryCommandHelpers.ResolveCacheDirectory(settings.CacheDirectory),
            DnsEndpoint = settings.DnsEndpoint,
            EnableEndpointAttribution = settings.EnableEndpointAttribution,
            ProbeVantage = settings.ProbeVantage,
            AzureServiceTagsJsonPath = settings.AzureServiceTagsJsonPath,
            DnsEnrichmentParallelism = settings.DnsEnrichmentParallelism,
            IncludeApexHttps = !settings.NoApexHttps,
            IncludeWwwHttps = !settings.NoWwwHttps,
            IncludeMxHosts = !settings.DisableMxDiscovery,
            IncludeMxHttps = settings.IncludeMxHttps,
            IncludeSmtpStartTls = !settings.DisableSmtpStartTls,
            IncludeSubmissionStartTls = !settings.DisableSubmissionStartTls,
            IncludeImapTls = settings.IncludeImapTls,
            IncludePop3Tls = settings.IncludePop3Tls,
            IncludeCtDiscoveredSubdomains = settings.IncludeCtSubdomains,
            VerifyCtDiscoveredSubdomains = settings.VerifyCtSubdomains,
            MaxCtRowsPerDomain = settings.MaxCtRowsPerDomain,
            MaxCtSubdomainsPerDomain = settings.MaxCtSubdomainsPerDomain,
            EnableNativeCtLogSubdomainSource = settings.EnableNativeCtLogs,
            EnableNativeCtSharedIngestion = !settings.DisableNativeCtSharedIngestion,
            NativeCtLogOnly = settings.NativeCtLogOnly,
            EnablePassiveCtFallback = settings.EnablePassiveCtFallback,
            EnablePassiveCtMetadataFallback = settings.EnablePassiveCtMetadataFallback,
            PassiveCtRequestTimeout = TimeSpan.FromSeconds(settings.PassiveCtRequestTimeoutSeconds),
            PassiveCtRetryCount = settings.PassiveCtRetryCount,
            PassiveCtRetryBaseDelay = TimeSpan.FromMilliseconds(settings.PassiveCtRetryBaseDelayMilliseconds),
            PassiveCtRetryMaxDelay = TimeSpan.FromMilliseconds(settings.PassiveCtRetryMaxDelayMilliseconds),
            PassiveCtSourceCooldown = TimeSpan.FromSeconds(settings.PassiveCtSourceCooldownSeconds),
            NativeCtLogListUrl = settings.NativeCtLogListUrl,
            NativeCtMaxLogs = settings.NativeCtMaxLogs,
            NativeCtMaxEntriesPerLog = settings.NativeCtMaxEntriesPerLog,
            NativeCtEntryBatchSize = settings.NativeCtEntryBatchSize,
            NativeCtInitialBackfillEntriesPerLog = settings.NativeCtInitialBackfillEntriesPerLog,
            NativeCtCursorStatePath = settings.NativeCtCursorStatePath,
            NativeCtIncludePendingLogs = settings.NativeCtIncludePendingLogs,
            NativeCtRequestDelay = TimeSpan.FromMilliseconds(settings.NativeCtRequestDelayMilliseconds),
            NativeCtRequestTimeout = TimeSpan.FromSeconds(settings.NativeCtRequestTimeoutSeconds),
            NativeCtRetryCount = settings.NativeCtRetryCount,
            NativeCtRetryBaseDelay = TimeSpan.FromMilliseconds(settings.NativeCtRetryBaseDelayMilliseconds),
            NativeCtRetryMaxDelay = TimeSpan.FromMilliseconds(settings.NativeCtRetryMaxDelayMilliseconds),
            NativeCtCircuitBreakerFailureThreshold = settings.NativeCtCircuitBreakerFailureThreshold,
            NativeCtCircuitBreakerDuration = TimeSpan.FromSeconds(settings.NativeCtCircuitBreakerDurationSeconds),
            NativeCtEnableCatchUpMode = !settings.DisableNativeCtCatchUpMode,
            NativeCtCatchUpLagThreshold = settings.NativeCtCatchUpLagThreshold,
            NativeCtCatchUpMaxEntriesPerLog = settings.NativeCtCatchUpMaxEntriesPerLog,
            NativeCtCatchUpBatchSize = settings.NativeCtCatchUpBatchSize,
            MaxMxHostsPerDomain = settings.MaxMxHostsPerDomain,
            MaxParallelism = settings.MaxParallelism,
            DiscoveryParallelism = settings.DiscoveryParallelism,
            MailTimeout = TimeSpan.FromSeconds(settings.MailTimeoutSeconds),
            FtpTlsTimeout = TimeSpan.FromSeconds(settings.FtpTlsTimeoutSeconds),
            HttpsTimeout = TimeSpan.FromSeconds(settings.HttpsTimeoutSeconds),
            MaxTargets = settings.MaxTargets,
            MaxProbeStartsPerSecond = settings.MaxProbeStartsPerSecond,
            ReuseRecentSnapshotEntries = settings.ReuseRecentResults,
            RecentSnapshotTtl = TimeSpan.FromHours(settings.RecentResultTtlHours),
            ReuseRecentFailureSnapshotEntries = settings.ReuseRecentFailures,
            RecentFailureSnapshotTtl = TimeSpan.FromHours(settings.RecentFailureResultTtlHours),
            ReprobeExpiringWithinDays = settings.ReprobeExpiringWithinDays,
            SkipRevocation = settings.SkipRevocation,
            CtProfile = settings.CtProfile,
            IncludeDefaultCtTemplate = !settings.DisableDefaultCtTemplate,
            EnableCensysCtSource = settings.EnableCensysCtSource,
            CensysApiId = settings.CensysApiId,
            CensysApiSecret = censysSecret,
            CensysCtApiUrlTemplate = settings.CensysCtApiUrlTemplate,
            EnableShodanCtSource = settings.EnableShodanCtSource,
            ShodanApiKey = shodanApiKey,
            ShodanCtApiUrlTemplate = settings.ShodanCtApiUrlTemplate,
            PersistSnapshot = !settings.NoPersist
        };
        if (settings.AdditionalEndpoints != null && settings.AdditionalEndpoints.Length > 0) {
            options.AdditionalEndpoints.AddRange(settings.AdditionalEndpoints.Where(endpoint => !string.IsNullOrWhiteSpace(endpoint)).Select(endpoint => endpoint.Trim()));
        }
        if (settings.CtApiTemplates != null && settings.CtApiTemplates.Length > 0) {
            options.CtApiTemplates.AddRange(settings.CtApiTemplates.Where(template => !string.IsNullOrWhiteSpace(template)).Select(template => template.Trim()));
        }
        if (settings.NativeCtLogUrls != null && settings.NativeCtLogUrls.Length > 0) {
            options.NativeCtLogUrls.AddRange(settings.NativeCtLogUrls.Where(url => !string.IsNullOrWhiteSpace(url)).Select(url => url.Trim()));
        }

        var capture = new CertificateInventoryCapture();
        var logger = new InternalLogger(false);
        CertificateInventoryCaptureResult result;
        try {
            result = await capture.CaptureAsync(domains, options, logger, cancellationToken).ConfigureAwait(false);
        } catch (OperationCanceledException) {
            CliOutput.Warning("Capture canceled.");
            return ExitCode.Cancelled;
        } catch (Exception ex) {
            CliOutput.Error($"Capture failed: {ex.Message}");
            return 1;
        }

        if (!string.IsNullOrWhiteSpace(settings.CsvPath)) {
            try {
                WriteCsv(result, settings.CsvPath!);
                string targetDecisionSummaryCsvPath = WriteTargetDecisionSummaryCsv(result, settings.CsvPath!);
                CliOutput.Note($"CSV written: {settings.CsvPath}");
                CliOutput.Note($"Target-decision summary CSV written: {targetDecisionSummaryCsvPath}");
            } catch (Exception ex) {
                CliOutput.Error($"Failed to write CSV: {ex.Message}");
                return 1;
            }
        }
        if (!string.IsNullOrWhiteSpace(settings.NdjsonPath)) {
            try {
                WriteNdjson(result, settings.NdjsonPath!);
                string targetDecisionSummaryNdjsonPath = WriteTargetDecisionSummaryNdjson(result, settings.NdjsonPath!);
                CliOutput.Note($"NDJSON written: {settings.NdjsonPath}");
                CliOutput.Note($"Target-decision summary NDJSON written: {targetDecisionSummaryNdjsonPath}");
            } catch (Exception ex) {
                CliOutput.Error($"Failed to write NDJSON: {ex.Message}");
                return 1;
            }
        }

        if (settings.Json) {
            Console.WriteLine(JsonSerializer.Serialize(result, JsonOptions.Default));
            return settings.FailOnWarningTargetDecisions && HasWarningTargetDecisionBuckets(result.TargetDecisionSummary)
                ? 2
                : 0;
        }

        IReadOnlyList<TargetDecisionSummaryEntry> warningTargetDecisionBuckets = GetWarningTargetDecisionBuckets(result.TargetDecisionSummary);
        int warningTargetDecisionEventCount = warningTargetDecisionBuckets.Sum(static summary => summary.Count);

        var summary = new KeyValueList();
        summary.Value("CapturedAtUtc", result.CapturedAtUtc.UtcDateTime.ToString("yyyy-MM-dd HH:mm:ss"));
        summary.Value("Domains", result.DomainCount.ToString());
        summary.Value("MX Hosts", result.MxHostCount.ToString());
        summary.Value("HTTPS Endpoints", result.HttpsEndpointCount.ToString());
        summary.Value("FTP TLS Endpoints", result.FtpTlsEndpointCount.ToString());
        summary.Value("CT Subdomains", result.CtDiscoveredSubdomainCount.ToString());
        summary.Value("CT -> HTTPS", result.CtPromotedHttpsCount.ToString());
        summary.Value("CT Skipped HTTPS", result.CtSkippedHttpsPromotionCount.ToString());
        summary.Value("CT Skipped Unresolved", result.CtSkippedUnresolvedHttpsPromotionCount.ToString());
        summary.Value("CT Skipped Low-Confidence", result.CtSkippedLowConfidenceHttpsPromotionCount.ToString());
        summary.Value("CT Duplicate HTTPS", result.CtSkippedDuplicateHttpsPromotionCount.ToString());
        summary.Value("MX -> HTTPS", result.MxPromotedHttpsCount.ToString());
        summary.Value("MX -> Mail", result.MxPromotedMailCount.ToString());
        summary.Value("MX Invalid Artifacts", result.MxInvalidArtifactCount.ToString());
        summary.Value("MX Duplicate Hosts", result.MxDuplicateHostCount.ToString());
        summary.Value("MX Duplicate HTTPS", result.MxSkippedDuplicateHttpsPromotionCount.ToString());
        summary.Value("Native CT Log Diagnostics", result.NativeCtLogDiagnostics.Count.ToString());
        summary.Value("Mail Endpoints", result.MailEndpointCount.ToString());
        summary.Value("HTTPS Before Limit", result.HttpsTargetCountBeforeLimit.ToString());
        summary.Value("Mail Before Limit", result.MailTargetCountBeforeLimit.ToString());
        summary.Value("FTP TLS Before Limit", result.FtpTlsTargetCountBeforeLimit.ToString());
        summary.Value("HTTPS Dropped By Limit", result.HttpsTargetCountDroppedByLimit.ToString());
        summary.Value("Mail Dropped By Limit", result.MailTargetCountDroppedByLimit.ToString());
        summary.Value("FTP TLS Dropped By Limit", result.FtpTlsTargetCountDroppedByLimit.ToString());
        summary.Value("Target Decision Diagnostics", result.TargetDecisionDiagnostics.Count.ToString());
        summary.Value("Target Decision Summary Buckets", result.TargetDecisionSummary.Count.ToString());
        summary.Value("Warning Decision Buckets", warningTargetDecisionBuckets.Count.ToString());
        summary.Value("Warning Decision Events", warningTargetDecisionEventCount.ToString());
        summary.Value("Snapshot Entries", result.EntryCount.ToString());
        summary.Value("Reused Recent", result.ReusedRecentEntryCount.ToString());
        summary.Value("Reused Recent HTTPS", result.ReusedRecentHttpsCount.ToString());
        summary.Value("Reused Recent Mail", result.ReusedRecentMailCount.ToString());
        summary.Value("Reused Recent FTP TLS", result.ReusedRecentFtpTlsCount.ToString());
        summary.Value("Reused Stable Failures", result.ReusedRecentFailureEntryCount.ToString());
        summary.Value("Probed HTTPS", result.ProbedHttpsCount.ToString());
        summary.Value("Probed Mail", result.ProbedMailCount.ToString());
        summary.Value("Probed FTP TLS", result.ProbedFtpTlsCount.ToString());
        summary.Value("Unique Endpoints", result.UniqueEndpointCount.ToString());
        summary.Value("Valid", result.ValidCount.ToString());
        summary.Value("Expired", result.ExpiredCount.ToString());
        summary.Value("Failed (no cert)", result.FailedCount.ToString());
        summary.Value("Snapshot Path", string.IsNullOrWhiteSpace(result.SnapshotPath) ? "-" : result.SnapshotPath);
        CliOutput.WriteSummary("Certificate inventory capture", summary);

        RenderTargetDecisionSummary(result);

        if (result.Warnings.Count > 0) {
            var warningTable = new Table();
            warningTable.Title = "Warnings";
            warningTable.Column("Message");
            foreach (var warning in result.Warnings.Take(50)) {
                warningTable.PlainRow(warning);
            }
            if (result.Warnings.Count > 50) {
                warningTable.PlainRow($"... {result.Warnings.Count - 50} more warning(s)");
            }
            Terminal.Write(warningTable);
        }

        if (settings.ShowEndpoints) {
            var endpointTable = new Table();
            endpointTable.Title = "Endpoints";
            endpointTable.Column("Type");
            endpointTable.Column("Endpoint");
            foreach (var endpoint in result.HttpsEndpoints.Take(500)) {
                endpointTable.PlainRow("HTTPS", endpoint);
            }
            foreach (var endpoint in result.MailEndpoints.Take(500)) {
                endpointTable.PlainRow("MAILTLS", endpoint);
            }
            foreach (var endpoint in result.FtpTlsEndpoints.Take(500)) {
                endpointTable.PlainRow("FTPTLS", endpoint);
            }
            Terminal.Write(endpointTable);
        }

        if (settings.FailOnWarningTargetDecisions && warningTargetDecisionBuckets.Count > 0) {
            CliOutput.Warning($"Strict target-decision mode failed: {warningTargetDecisionBuckets.Count} warning bucket(s) covering {warningTargetDecisionEventCount} event(s).");
            return 2;
        }

        return 0;
    }

    internal static void WriteCsv(CertificateInventoryCaptureResult result, string path) {
        var fullPath = Path.GetFullPath(path);
        var directory = Path.GetDirectoryName(fullPath);
        if (!string.IsNullOrWhiteSpace(directory)) {
            Directory.CreateDirectory(directory);
        }

        var sb = new StringBuilder();
        sb.AppendLine("CapturedAtUtc,Host,ResolvedHost,Service,Scheme,Port,ObservedAtUtc,ProbeVantage,DnsResolver,DnsObservedAtUtc,DnsObservationErrors,RemoteAddress,RemoteAddressFamily,ResolvedAddresses,CnameChain,RedirectTargets,AttributionProvider,AttributionService,AttributionConfidence,AttributionScore,AttributionRuleId,AttributionRuleVersion,AttributionEvidence,AttributionCandidates,AttributionEvaluatedAtUtc,AttributionAmbiguous,AzureServiceTagSource,AzureServiceTagChangeNumber,AzureServiceTagCloud,AzureServiceTagRetrievedAtUtc,CertificateThumbprint,CertificateSerialNumber,CertificateSubject,CertificateIssuer,CertificateRootIssuer,NotAfterUtc,DaysToExpire,Valid,Expired,IsReachable,FailureKind,FailureReason,HostnameMatch,ChainComplete,AuthenticationProfile,AllowsServerAuthentication,AllowsClientAuthentication,AllowsSecureEmail,PresentInCtLogs,CtDiscoverySources,CtTemplateFormatErrors,CertificateChainSource,TargetOrigins,CaptureDisposition");
        foreach (var entry in result.Snapshot.Entries) {
            sb.Append(CertificateInventoryCommandHelpers.EscapeCsv(result.CapturedAtUtc.UtcDateTime.ToString("O")));
            sb.Append(',');
            sb.Append(CertificateInventoryCommandHelpers.EscapeCsv(entry.Host));
            sb.Append(',');
            sb.Append(CertificateInventoryCommandHelpers.EscapeCsv(entry.ResolvedHost));
            sb.Append(',');
            sb.Append(CertificateInventoryCommandHelpers.EscapeCsv(entry.Service));
            sb.Append(',');
            sb.Append(CertificateInventoryCommandHelpers.EscapeCsv(entry.Scheme));
            sb.Append(',');
            sb.Append(entry.Port);
            sb.Append(',');
            sb.Append(CertificateInventoryCommandHelpers.EscapeCsv(entry.ObservedAtUtc?.UtcDateTime.ToString("O") ?? string.Empty));
            sb.Append(',');
            sb.Append(CertificateInventoryCommandHelpers.EscapeCsv(entry.ProbeVantage));
            sb.Append(',');
            sb.Append(CertificateInventoryCommandHelpers.EscapeCsv(entry.DnsResolver));
            sb.Append(',');
            sb.Append(CertificateInventoryCommandHelpers.EscapeCsv(entry.DnsObservedAtUtc?.UtcDateTime.ToString("O") ?? string.Empty));
            sb.Append(',');
            sb.Append(CertificateInventoryCommandHelpers.EscapeCsv(string.Join("|", entry.DnsObservationErrors ?? Array.Empty<string>())));
            sb.Append(',');
            sb.Append(CertificateInventoryCommandHelpers.EscapeCsv(entry.RemoteAddress));
            sb.Append(',');
            sb.Append(CertificateInventoryCommandHelpers.EscapeCsv(entry.RemoteAddressFamily));
            sb.Append(',');
            sb.Append(CertificateInventoryCommandHelpers.EscapeCsv(string.Join("|", entry.ResolvedAddresses ?? Array.Empty<string>())));
            sb.Append(',');
            sb.Append(CertificateInventoryCommandHelpers.EscapeCsv(string.Join("|", entry.CnameChain ?? Array.Empty<string>())));
            sb.Append(',');
            sb.Append(CertificateInventoryCommandHelpers.EscapeCsv(string.Join("|", entry.RedirectTargets ?? Array.Empty<string>())));
            sb.Append(',');
            sb.Append(CertificateInventoryCommandHelpers.EscapeCsv(entry.Attribution?.Primary?.ProviderId));
            sb.Append(',');
            sb.Append(CertificateInventoryCommandHelpers.EscapeCsv(entry.Attribution?.Primary?.ServiceId));
            sb.Append(',');
            sb.Append(CertificateInventoryCommandHelpers.EscapeCsv(entry.Attribution?.Primary?.Confidence.ToString()));
            sb.Append(',');
            sb.Append(entry.Attribution?.Primary?.Score.ToString("0.###", System.Globalization.CultureInfo.InvariantCulture) ?? string.Empty);
            sb.Append(',');
            sb.Append(CertificateInventoryCommandHelpers.EscapeCsv(entry.Attribution?.Primary?.RuleId));
            sb.Append(',');
            sb.Append(CertificateInventoryCommandHelpers.EscapeCsv(entry.Attribution?.Primary?.RuleVersion));
            sb.Append(',');
            sb.Append(CertificateInventoryCommandHelpers.EscapeCsv(string.Join("|", entry.Attribution?.Primary?.Evidence.Select(evidence => $"{evidence.Kind}:{evidence.ObservedValue}->{evidence.MatchedValue}") ?? Array.Empty<string>())));
            sb.Append(',');
            sb.Append(CertificateInventoryCommandHelpers.EscapeCsv(JsonSerializer.Serialize(entry.Attribution?.Candidates ?? Array.Empty<Providers.Endpoint.EndpointAttributionCandidate>())));
            sb.Append(',');
            sb.Append(CertificateInventoryCommandHelpers.EscapeCsv(entry.Attribution?.EvaluatedAtUtc.UtcDateTime.ToString("O") ?? string.Empty));
            sb.Append(',');
            sb.Append(entry.Attribution?.IsAmbiguous.ToString() ?? string.Empty);
            sb.Append(',');
            sb.Append(CertificateInventoryCommandHelpers.EscapeCsv(entry.Attribution?.AzureServiceTagSource));
            sb.Append(',');
            sb.Append(CertificateInventoryCommandHelpers.EscapeCsv(entry.Attribution?.AzureServiceTagChangeNumber));
            sb.Append(',');
            sb.Append(CertificateInventoryCommandHelpers.EscapeCsv(entry.Attribution?.AzureServiceTagCloud));
            sb.Append(',');
            sb.Append(CertificateInventoryCommandHelpers.EscapeCsv(entry.Attribution?.AzureServiceTagRetrievedAtUtc?.UtcDateTime.ToString("O") ?? string.Empty));
            sb.Append(',');
            sb.Append(CertificateInventoryCommandHelpers.EscapeCsv(entry.CertificateThumbprint));
            sb.Append(',');
            sb.Append(CertificateInventoryCommandHelpers.EscapeCsv(entry.CertificateSerialNumber));
            sb.Append(',');
            sb.Append(CertificateInventoryCommandHelpers.EscapeCsv(entry.CertificateSubject));
            sb.Append(',');
            sb.Append(CertificateInventoryCommandHelpers.EscapeCsv(entry.CertificateIssuer));
            sb.Append(',');
            sb.Append(CertificateInventoryCommandHelpers.EscapeCsv(entry.CertificateRootIssuer));
            sb.Append(',');
            sb.Append(CertificateInventoryCommandHelpers.EscapeCsv(entry.NotAfterUtc?.UtcDateTime.ToString("O") ?? string.Empty));
            sb.Append(',');
            sb.Append(entry.DaysToExpire);
            sb.Append(',');
            sb.Append(entry.Valid);
            sb.Append(',');
            sb.Append(entry.Expired);
            sb.Append(',');
            sb.Append(entry.IsReachable);
            sb.Append(',');
            sb.Append(CertificateInventoryCommandHelpers.EscapeCsv(entry.FailureKind.ToString()));
            sb.Append(',');
            sb.Append(CertificateInventoryCommandHelpers.EscapeCsv(entry.FailureReason));
            sb.Append(',');
            sb.Append(entry.HostnameMatch);
            sb.Append(',');
            sb.Append(entry.ChainComplete);
            sb.Append(',');
            sb.Append(CertificateInventoryCommandHelpers.EscapeCsv(entry.AuthenticationProfile));
            sb.Append(',');
            sb.Append(entry.AllowsServerAuthentication);
            sb.Append(',');
            sb.Append(entry.AllowsClientAuthentication);
            sb.Append(',');
            sb.Append(entry.AllowsSecureEmail);
            sb.Append(',');
            sb.Append(entry.PresentInCtLogs);
            sb.Append(',');
            sb.Append(CertificateInventoryCommandHelpers.EscapeCsv(string.Join("|", entry.CtDiscoverySources ?? Array.Empty<string>())));
            sb.Append(',');
            sb.Append(CertificateInventoryCommandHelpers.EscapeCsv(string.Join("|", entry.CtTemplateFormatErrors ?? Array.Empty<string>())));
            sb.Append(',');
            sb.Append(CertificateInventoryCommandHelpers.EscapeCsv(entry.CertificateChainSource));
            sb.Append(',');
            sb.Append(CertificateInventoryCommandHelpers.EscapeCsv(string.Join("|", entry.TargetOrigins ?? Array.Empty<string>())));
            sb.Append(',');
            sb.Append(CertificateInventoryCommandHelpers.EscapeCsv(entry.CaptureDisposition));
            sb.AppendLine();
        }

        CertificateInventoryCommandHelpers.WriteUtf8Text(fullPath, sb.ToString());
    }

    private static string WriteTargetDecisionSummaryCsv(CertificateInventoryCaptureResult result, string path) {
        var fullPath = GetCompanionExportPath(path, "target-decision-summary");
        var directory = Path.GetDirectoryName(fullPath);
        if (!string.IsNullOrWhiteSpace(directory)) {
            Directory.CreateDirectory(directory);
        }

        var sb = new StringBuilder();
        sb.AppendLine("CapturedAtUtc,Stage,Action,Reason,Severity,RecommendedAction,Count,ExampleTargets,ExampleServices,TargetOrigins");
        foreach (var summary in result.TargetDecisionSummary) {
            sb.Append(CertificateInventoryCommandHelpers.EscapeCsv(result.CapturedAtUtc.UtcDateTime.ToString("O")));
            sb.Append(',');
            sb.Append(CertificateInventoryCommandHelpers.EscapeCsv(summary.Stage));
            sb.Append(',');
            sb.Append(CertificateInventoryCommandHelpers.EscapeCsv(summary.Action));
            sb.Append(',');
            sb.Append(CertificateInventoryCommandHelpers.EscapeCsv(summary.Reason));
            sb.Append(',');
            sb.Append(CertificateInventoryCommandHelpers.EscapeCsv(summary.Severity));
            sb.Append(',');
            sb.Append(CertificateInventoryCommandHelpers.EscapeCsv(summary.RecommendedAction));
            sb.Append(',');
            sb.Append(summary.Count);
            sb.Append(',');
            sb.Append(CertificateInventoryCommandHelpers.EscapeCsv(string.Join("|", summary.ExampleTargets ?? Array.Empty<string>())));
            sb.Append(',');
            sb.Append(CertificateInventoryCommandHelpers.EscapeCsv(string.Join("|", summary.ExampleServices ?? Array.Empty<string>())));
            sb.Append(',');
            sb.Append(CertificateInventoryCommandHelpers.EscapeCsv(string.Join("|", summary.TargetOrigins ?? Array.Empty<string>())));
            sb.AppendLine();
        }

        CertificateInventoryCommandHelpers.WriteUtf8Text(fullPath, sb.ToString());
        return fullPath;
    }

    private static void WriteNdjson(CertificateInventoryCaptureResult result, string path) {
        var fullPath = Path.GetFullPath(path);
        var directory = Path.GetDirectoryName(fullPath);
        if (!string.IsNullOrWhiteSpace(directory)) {
            Directory.CreateDirectory(directory);
        }

        var sb = new StringBuilder();
        foreach (var entry in result.Snapshot.Entries) {
            sb.AppendLine(CertificateInventoryCommandHelpers.SerializeJsonLine(new {
                result.CapturedAtUtc,
                Entry = entry
            }));
        }
        CertificateInventoryCommandHelpers.WriteUtf8Text(fullPath, sb.ToString());
    }

    private static string WriteTargetDecisionSummaryNdjson(CertificateInventoryCaptureResult result, string path) {
        var fullPath = GetCompanionExportPath(path, "target-decision-summary");
        var directory = Path.GetDirectoryName(fullPath);
        if (!string.IsNullOrWhiteSpace(directory)) {
            Directory.CreateDirectory(directory);
        }

        var sb = new StringBuilder();
        foreach (var summary in result.TargetDecisionSummary) {
            sb.AppendLine(CertificateInventoryCommandHelpers.SerializeJsonLine(new {
                result.CapturedAtUtc,
                RecordType = "TargetDecisionSummary",
                Summary = summary
            }));
        }
        CertificateInventoryCommandHelpers.WriteUtf8Text(fullPath, sb.ToString());
        return fullPath;
    }

    private static string GetCompanionExportPath(string path, string suffix) {
        var fullPath = Path.GetFullPath(path);
        string directory = Path.GetDirectoryName(fullPath) ?? string.Empty;
        string fileNameWithoutExtension = Path.GetFileNameWithoutExtension(fullPath);
        string extension = Path.GetExtension(fullPath);
        string companionFileName = string.IsNullOrWhiteSpace(extension)
            ? $"{fileNameWithoutExtension}.{suffix}"
            : $"{fileNameWithoutExtension}.{suffix}{extension}";
        return string.IsNullOrWhiteSpace(directory)
            ? companionFileName
            : Path.Combine(directory, companionFileName);
    }

    private static void RenderTargetDecisionSummary(CertificateInventoryCaptureResult result) {
        if (result.TargetDecisionSummary == null || result.TargetDecisionSummary.Count == 0) {
            return;
        }

        var table = new Table();
        table.Title = "Target Decisions";
        table.Column("Severity");
        table.Column("Stage");
        table.Column("Reason");
        table.Column("Count");
        table.Column("Recommended Action");
        table.Column("Examples");

        IReadOnlyList<TargetDecisionSummaryEntry> ordered = result.TargetDecisionSummary
            .OrderBy(static summary => GetTargetDecisionSeveritySortOrder(summary.Severity))
            .ThenByDescending(static summary => summary.Count)
            .ThenBy(static summary => summary.Stage, StringComparer.OrdinalIgnoreCase)
            .ThenBy(static summary => summary.Reason, StringComparer.OrdinalIgnoreCase)
            .Take(20)
            .ToList();

        foreach (TargetDecisionSummaryEntry summary in ordered) {
            string severity = string.IsNullOrWhiteSpace(summary.Severity) ? "informational" : summary.Severity;
            string examples = summary.ExampleTargets == null || summary.ExampleTargets.Count == 0
                ? "-"
                : string.Join(", ", summary.ExampleTargets.Take(3));
            table.PlainRow(
                severity,
                summary.Stage,
                summary.Reason,
                summary.Count.ToString(),
                (summary.RecommendedAction ?? string.Empty),
                examples);
        }

        if (result.TargetDecisionSummary.Count > ordered.Count) {
            table.PlainRow("...", "...", "...", (result.TargetDecisionSummary.Count - ordered.Count).ToString(), "...", "...");
        }

        Terminal.Write(table);
    }

    private static int GetTargetDecisionSeveritySortOrder(string? severity) {
        if (string.Equals(severity, "warning", StringComparison.OrdinalIgnoreCase)) {
            return 0;
        }
        if (string.Equals(severity, "informational", StringComparison.OrdinalIgnoreCase)) {
            return 1;
        }

        return 2;
    }

    private static bool HasWarningTargetDecisionBuckets(IReadOnlyList<TargetDecisionSummaryEntry>? summaries) {
        return GetWarningTargetDecisionBuckets(summaries).Count > 0;
    }

    private static IReadOnlyList<TargetDecisionSummaryEntry> GetWarningTargetDecisionBuckets(IReadOnlyList<TargetDecisionSummaryEntry>? summaries) {
        if (summaries == null || summaries.Count == 0) {
            return Array.Empty<TargetDecisionSummaryEntry>();
        }

        return summaries
            .Where(static summary => string.Equals(summary.Severity, "warning", StringComparison.OrdinalIgnoreCase))
            .ToList();
    }

    private static string? ResolveSecret(string? directValue, string? envVariableName) {
        if (!string.IsNullOrWhiteSpace(directValue)) {
            return directValue;
        }
        if (envVariableName == null) {
            return null;
        }
        var trimmedName = envVariableName.Trim();
        if (trimmedName.Length == 0) {
            return null;
        }
        return Environment.GetEnvironmentVariable(trimmedName);
    }
}
