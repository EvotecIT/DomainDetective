using DomainDetective.Helpers;
using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Net.Http;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;

namespace DomainDetective;

/// <summary>
/// Builds a certificate transparency (CT) timeline for a domain and summarizes
/// issuer diversity, certificate validity status, and basic anomalies.
/// </summary>
/// <para>Part of the DomainDetective project.</para>
public sealed partial class CertificateTransparencyTimelineAnalysis : IHasAssessments
{
    /// <summary>The domain being analyzed.</summary>
    public string? Subject { get; private set; }

    /// <summary>CT query template for wildcard query (includes subdomains).</summary>
    public string CrtShWildcardUrlTemplate { get; set; } = "https://crt.sh/?q=%25.{0}&output=json";

    /// <summary>CT query template for exact-name query (covers apex-only certificates).</summary>
    public string CrtShExactUrlTemplate { get; set; } = "https://crt.sh/?q={0}&output=json";

    /// <summary>Cert Spotter query template, used next to crt.sh and when crt.sh queries fail.</summary>
    public string CertSpotterUrlTemplate { get; set; } = "https://api.certspotter.com/v1/issuances?domain={0}&include_subdomains=true&expand=dns_names&expand=issuer";

    /// <summary>
    /// When true (default), Cert Spotter adds the unexpired certificates that crt.sh does not list yet, and supplies the
    /// timeline when crt.sh fails. It is not asked when <see cref="Provider"/> answered.
    /// </summary>
    public bool UseCertSpotterFallback { get; set; } = true;

    /// <summary>
    /// Optional override returning the JSON payload for a given CT URL.
    /// Used by tests and offline callers.
    /// </summary>
    public Func<string, CancellationToken, Task<string>>? QueryOverride { get; set; }

    /// <summary>
    /// Optional CT provider queried before crt.sh, for example <c>DdctApiCertificateTransparencyProvider</c> for a
    /// DDCT instance. When it fails, the analysis falls back to crt.sh and Cert Spotter and records why.
    /// </summary>
    public ICtCertificateTransparencyProvider? Provider { get; set; }

    /// <summary>Maximum number of pages read from <see cref="Provider"/>.</summary>
    public int ProviderMaxPages { get; set; } = 20;

    /// <summary>Source that supplied the timeline: the provider id (for example <c>ddct-api</c>), <c>crt.sh</c> or <c>certspotter</c>.</summary>
    public string Source { get; private set; } = string.Empty;

    /// <summary>Why <see cref="Provider"/> was not used, when it failed and another source answered.</summary>
    public string? ProviderFailureReason { get; private set; }

    /// <summary>True when CT query succeeded and parsing completed.</summary>
    public bool QuerySucceeded { get; private set; }

    /// <summary>If <see cref="QuerySucceeded"/> is false, this may contain a short reason.</summary>
    public string? FailureReason { get; private set; }

    /// <summary>Total number of CT rows processed (may include duplicates).</summary>
    public int CertificateObservationCount { get; private set; }

    /// <summary>Total number of unique certificates observed (deduped).</summary>
    public int UniqueCertificateCount { get; private set; }

    /// <summary>Earliest CT entry timestamp observed.</summary>
    public DateTimeOffset? FirstSeenUtc { get; private set; }

    /// <summary>Latest CT entry timestamp observed.</summary>
    public DateTimeOffset? LastSeenUtc { get; private set; }

    /// <summary>Distinct issuer count observed across unique certificates.</summary>
    public int DistinctIssuerCount => IssuerCounts.Count;

    /// <summary>Issuer name → count (unique certificates, best-effort).</summary>
    public IReadOnlyDictionary<string, int> IssuerCounts { get; private set; } = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);

    /// <summary>Number of currently active certificates (based on validity window).</summary>
    public int ActiveCertificateCount { get; private set; }

    /// <summary>Number of expired certificates (based on validity window).</summary>
    public int ExpiredCertificateCount { get; private set; }

    /// <summary>Number of certificates not yet valid (based on validity window).</summary>
    public int NotYetValidCertificateCount { get; private set; }

    /// <summary>Number of wildcard certificates observed (common name or SAN contains '*').</summary>
    public int WildcardCertificateCount { get; private set; }

    /// <summary>Unique certificates issued in the last 7 days (based on CT entry timestamp).</summary>
    public int IssuedLast7Days { get; private set; }

    /// <summary>Unique certificates issued in the last 30 days (based on CT entry timestamp).</summary>
    public int IssuedLast30Days { get; private set; }

    /// <summary>True when processing was capped to protect performance.</summary>
    public bool ResultsCapped { get; private set; }

    /// <summary>True when <see cref="Timeline"/> shows only the most recent <see cref="MaxTimelineBuckets"/> months; the counts still cover every certificate read.</summary>
    public bool TimelineTruncated { get; private set; }

    /// <summary>
    /// True when one of the CT queries failed while another answered (for example the subdomain query failed but the
    /// exact-name query succeeded). The timeline then covers only part of the history, like a capped answer.
    /// </summary>
    public bool PartialResults { get; private set; }

    /// <summary>Maximum number of CT rows to process across all queries.</summary>
    public int MaxCtRowsToProcess { get; set; } = 10_000;

    /// <summary>Maximum number of unique certificates to retain in memory.</summary>
    public int MaxUniqueCertificates { get; set; } = 10_000;

    /// <summary>Maximum number of timeline buckets to keep.</summary>
    public int MaxTimelineBuckets { get; set; } = 240;

    /// <summary>Maximum number of recent certificate samples to keep.</summary>
    public int MaxRecentCertificates { get; set; } = 200;

    /// <summary>CT timeline buckets (monthly) based on entry timestamps.</summary>
    public IReadOnlyList<CtTimelineBucket> Timeline { get; private set; } = Array.Empty<CtTimelineBucket>();

    /// <summary>
    /// Unique certificates returned without any issuance date. They stay undated and are left out of the issuance counts
    /// and the timeline, so those counts cover only the dated certificates.
    /// </summary>
    public int UndatedCertificateCount { get; private set; }

    /// <summary>Most recent unique certificates (sample) sorted by entry timestamp descending.</summary>
    public IReadOnlyList<CtCertificateSample> RecentCertificates { get; private set; } = Array.Empty<CtCertificateSample>();

    /// <summary>Thresholds for <see cref="RenewalSeries"/>; the defaults when null.</summary>
    public CertificateRenewalCadenceOptions? RenewalCadenceOptions { get; set; }

    /// <summary>
    /// Certificate series in use under the domain (the certificates issued for one name over time) and how each one is
    /// renewed, from every certificate read rather than only <see cref="RecentCertificates"/>.
    /// </summary>
    public IReadOnlyList<CertificateRenewalSeries> RenewalSeries { get; internal set; } = Array.Empty<CertificateRenewalSeries>();

    /// <summary>Assessment collection for report-friendly output.</summary>
    public List<Assessment> Assessments { get; } = new();

    /// <summary>
    /// Performs CT-backed timeline analysis for the specified <paramref name="domain"/>.
    /// </summary>
    public async Task AnalyzeAsync(string domain, InternalLogger? logger = null, CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(domain))
        {
            throw new ArgumentNullException(nameof(domain));
        }

        Reset();
        Subject = DomainHelper.ValidateIdn(domain);

        var urls = BuildQueryUrls(Subject!);
        if (urls.Count == 0 && Provider == null)
        {
            QuerySucceeded = true;
            return;
        }

        var now = DateTimeOffset.UtcNow;
        var certs = new Dictionary<string, CtCertificateAggregate>(StringComparer.OrdinalIgnoreCase);

        try
        {
            var anyPayloadParsed = false;
            string? lastFailure = null;
            if (Provider != null)
            {
                try
                {
                    anyPayloadParsed = await QueryProviderAsync(Provider, certs, logger, cancellationToken).ConfigureAwait(false);
                    Source = Provider.ProviderId;
                }
                catch (Exception ex) when (ex is not OperationCanceledException || !cancellationToken.IsCancellationRequested)
                {
                    // HttpClient reports its own timeout as a cancellation; unless the caller cancelled, that is a
                    // provider failure and crt.sh is tried instead.
                    // Start the fallback from a clean slate so a half-read provider answer is not mixed in.
                    ResetCounters();
                    certs.Clear();
                    ProviderFailureReason = ex.Message;
                    lastFailure = $"{Provider.ProviderId}: {ex.Message}";
                    logger?.WriteVerbose("CT provider {0} failed for {1}: {2}", Provider.ProviderId, Subject, ex.Message);
                }
                if (anyPayloadParsed && certs.Count == 0)
                {
                    // DDCT holds only the names it monitors, so "no certificates" there is not an answer for the
                    // domain: ask crt.sh instead of reading it as an empty history.
                    anyPayloadParsed = false;
                    Source = string.Empty;
                    ResetCounters();
                    logger?.WriteVerbose("CT provider {0} returned no certificates for {1}; querying crt.sh", Provider.ProviderId, Subject);
                }
                if (anyPayloadParsed)
                {
                    urls.Clear();
                }
            }

            int failedQueries = 0;
            foreach (var url in urls)
            {
                // Only the row limit skips the remaining queries; past the unique-certificate cap a later query can
                // still add entries to retained issuances.
                if (RowLimitReached)
                {
                    ResultsCapped = true;
                    break;
                }

                cancellationToken.ThrowIfCancellationRequested();
                try
                {
                    var json = await FetchJsonAsync(url, cancellationToken).ConfigureAwait(false);
                    bool parsed = ParseCtJson(json, certs, logger);
                    if (parsed && Source.Length == 0) Source = "crt.sh";
                    // An empty body answers nothing for this query.
                    if (!parsed) failedQueries++;
                    anyPayloadParsed |= parsed;
                }
                catch (Exception ex) when (ex is not OperationCanceledException || !cancellationToken.IsCancellationRequested)
                {
                    failedQueries++;
                    lastFailure = ex.Message;
                    logger?.WriteVerbose("Primary CT source failed for {0}: {1}", Subject, ex.Message);
                }
            }

            // crt.sh has the long history but can be months behind; Cert Spotter lists only unexpired certificates.
            bool crtShAnswered = anyPayloadParsed && urls.Count > 0;
            if (UseCertSpotterFallback && crtShAnswered && RowLimitReached)
            {
                ResultsCapped = true;
                CurrentCertificatesFailureReason = "The CT row limit was reached before Cert Spotter was asked.";
            }

            if (UseCertSpotterFallback && (!anyPayloadParsed || (crtShAnswered && !RowLimitReached)))
            {
                try
                {
                    int known = certs.Count;
                    bool parsed = await ReadCertSpotterAsync(certs, logger, cancellationToken).ConfigureAwait(false);
                    if (parsed && (!crtShAnswered || (known == 0 && certs.Count > 0)))
                    {
                        Source = "certspotter";
                    }

                    if (crtShAnswered && !parsed && !string.IsNullOrWhiteSpace(CertSpotterUrlTemplate))
                    {
                        CurrentCertificatesFailureReason = "Cert Spotter did not answer.";
                    }

                    anyPayloadParsed |= parsed;
                }
                catch (Exception ex) when (ex is not OperationCanceledException || !cancellationToken.IsCancellationRequested)
                {
                    if (crtShAnswered)
                    {
                        CurrentCertificatesFailureReason = $"Cert Spotter did not answer: {ex.Message}";
                    }

                    lastFailure = lastFailure == null ? ex.Message : $"{lastFailure}; fallback failed: {ex.Message}";
                    logger?.WriteVerbose("Cert Spotter failed for {0}: {1}", Subject, ex.Message);
                }
            }

            // A crt.sh query failed while another one or Cert Spotter answered: what was read is real, but it is not the whole history.
            if (anyPayloadParsed && failedQueries > 0)
            {
                PartialResults = true;
            }

            if (!anyPayloadParsed)
            {
                throw new InvalidOperationException(lastFailure ?? "No CT source succeeded.");
            }

            QuerySucceeded = true;
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (JsonException ex)
        {
            QuerySucceeded = false;
            FailureReason = ex.Message;
            Assessments.Add(new Assessment
            {
                Severity = AssessmentSeverity.Error,
                Category = "CT Timeline",
                Code = CtTimelineCodes.ParseFailed,
                Target = Subject,
                Message = $"CT response parsing failed: {ex.Message}"
            });
            return;
        }
        catch (Exception ex)
        {
            QuerySucceeded = false;
            FailureReason = ex.Message;
            Assessments.Add(new Assessment
            {
                Severity = AssessmentSeverity.Error,
                Category = "CT Timeline",
                Code = CtTimelineCodes.QueryFailed,
                Target = Subject,
                Message = $"CT query failed: {ex.Message}"
            });
            return;
        }

        ApplyCertificateStatistics(now, certs.Values);

        if (!QuerySucceeded)
        {
            return;
        }

        if (UniqueCertificateCount == 0)
        {
            Assessments.Add(new Assessment
            {
                Severity = AssessmentSeverity.Warning,
                Category = "CT Timeline",
                Code = CtTimelineCodes.NoResults,
                Target = Subject,
                Message = "No certificate transparency results found."
            });
            return;
        }

        Assessments.Add(new Assessment
        {
            Severity = AssessmentSeverity.Info,
            Category = "CT Timeline",
            Code = CtTimelineCodes.ResultsPresent,
            Target = Subject,
            Message = $"Observed {UniqueCertificateCount} unique certificate(s) across {DistinctIssuerCount} issuer(s)."
        });

        if (ResultsCapped)
        {
            Assessments.Add(new Assessment
            {
                Severity = AssessmentSeverity.Info,
                Category = "CT Timeline",
                Code = CtTimelineCodes.ResultsCapped,
                Target = Subject,
                Message = $"CT processing capped at {Math.Max(0, MaxCtRowsToProcess)} row(s) / {Math.Max(0, MaxUniqueCertificates)} certificate(s)."
            });
        }

        if (ActiveCertificateCount == 0 && (ExpiredCertificateCount + NotYetValidCertificateCount) > 0)
        {
            Assessments.Add(new Assessment
            {
                // Without the second source this can also mean that crt.sh is behind.
                Severity = CurrentCertificatesFailureReason == null ? AssessmentSeverity.Warning : AssessmentSeverity.Info,
                Category = "CT Timeline",
                Code = CtTimelineCodes.NoActiveCertificates,
                Target = Subject,
                Message = CurrentCertificatesFailureReason == null
                    ? "No currently active certificates were observed in CT results."
                    : $"It is not known whether the domain has active certificates: crt.sh lists none, but it can be months behind. {CurrentCertificatesFailureReason}"
            });
        }

        const int highIssuerThreshold = 10;
        if (DistinctIssuerCount >= highIssuerThreshold)
        {
            Assessments.Add(new Assessment
            {
                Severity = AssessmentSeverity.Warning,
                Category = "CT Timeline",
                Code = CtTimelineCodes.HighIssuerDiversity,
                Target = Subject,
                Message = $"High issuer diversity observed ({DistinctIssuerCount} issuers)."
            });
        }

        if (ManualRenewalAssessment(RenewalSeries, Subject, now) is { } manualRenewal)
        {
            Assessments.Add(manualRenewal);
        }

        await FindUnexpectedCertificatesAsync(certs.Values, now, cancellationToken).ConfigureAwait(false);

        const int issuanceVelocityThreshold7d = 25;
        if (IssuedLast7Days >= issuanceVelocityThreshold7d)
        {
            Assessments.Add(new Assessment
            {
                Severity = AssessmentSeverity.Warning,
                Category = "CT Timeline",
                Code = CtTimelineCodes.HighIssuanceVelocity,
                Target = Subject,
                Message = $"High certificate issuance volume in last 7 days: {IssuedLast7Days}."
            });
        }
    }

    /// <summary>
    /// The finding for series renewed by hand, or null when there are none. A warning when the next certificate of some
    /// such series must already be shorter-lived; otherwise there is still one renewal at today's limit, and it is
    /// reported for information.
    /// </summary>
    internal static Assessment? ManualRenewalAssessment(IReadOnlyList<CertificateRenewalSeries> series, string? subject, DateTimeOffset now)
    {
        int manualSeries = series.Count(static item => item.Cadence == CertificateRenewalCadence.Manual);
        if (manualSeries == 0)
        {
            return null;
        }

        var summary = CertificateRenewalSummary.Summarize(series, now);
        bool shorterNext = series.Any(item => item.Cadence == CertificateRenewalCadence.Manual && item.NextRenewalUnderShorterLimit(now));
        return new Assessment
        {
            Severity = shorterNext ? AssessmentSeverity.Warning : AssessmentSeverity.Info,
            Category = "CT Timeline",
            Code = CtTimelineCodes.ManualRenewal,
            Target = subject,
            // The lifetime schedule is explained once with the renewal summary; the finding names the series and the next step.
            Message = $"{summary.Headline}: {string.Join(", ", summary.ManualSeries.Take(5).Select(static item => item.Name))}{(manualSeries > 5 ? $" and {manualSeries - 5} more" : string.Empty)}. " +
                ReplacementStep(CertificateLifetimeSchedule.ForReplacements(summary.ManualSeries, now) ?? summary.CurrentStep, now)
        };
    }

    // The limit their next certificates fall under: a date while it is still ahead, otherwise the limit as it stands.
    private static string ReplacementStep(CertificateLifetimeStep step, DateTimeOffset now) => step.EffectiveUtc > now.UtcDateTime
        ? $"From {step.EffectiveText} each needs at least {step.MinimumRenewalsPerYear} renewals a year."
        : $"Their next certificates last at most {step.MaximumValidityDays} days, so each needs at least {step.MinimumRenewalsPerYear} renewals a year.";

    private void Reset()
    {
        Subject = null;
        QuerySucceeded = false;
        FailureReason = null;
        Source = string.Empty;
        ProviderFailureReason = null;
        ResetCounters();
        Assessments.Clear();
    }

    private void ResetCounters()
    {
        CertificateObservationCount = 0;
        UniqueCertificateCount = 0;
        FirstSeenUtc = null;
        LastSeenUtc = null;
        IssuerCounts = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
        ActiveCertificateCount = 0;
        ExpiredCertificateCount = 0;
        NotYetValidCertificateCount = 0;
        WildcardCertificateCount = 0;
        IssuedLast7Days = 0;
        IssuedLast30Days = 0;
        UndatedCertificateCount = 0;
        ResultsCapped = false;
        TimelineTruncated = false;
        PartialResults = false;
        CurrentCertificatesFailureReason = null;
        Timeline = Array.Empty<CtTimelineBucket>();
        RecentCertificates = Array.Empty<CtCertificateSample>();
        RenewalSeries = Array.Empty<CertificateRenewalSeries>();
        UnexpectedCertificates = Array.Empty<UnexpectedCertificate>();
        CaaComparisonFailureReason = null;
    }

    private List<string> BuildQueryUrls(string domain)
    {
        var list = new List<string>(2);
        if (!string.IsNullOrWhiteSpace(CrtShWildcardUrlTemplate))
        {
            list.Add(string.Format(CrtShWildcardUrlTemplate, domain));
        }
        if (!string.IsNullOrWhiteSpace(CrtShExactUrlTemplate))
        {
            list.Add(string.Format(CrtShExactUrlTemplate, domain));
        }
        return list.Distinct(StringComparer.OrdinalIgnoreCase).ToList();
    }

    private string? BuildCertSpotterUrl(string domain)
    {
        if (string.IsNullOrWhiteSpace(CertSpotterUrlTemplate))
        {
            return null;
        }

        return string.Format(CertSpotterUrlTemplate, Uri.EscapeDataString(domain));
    }

    private async Task<string> FetchJsonAsync(string url, CancellationToken cancellationToken)
    {
        if (QueryOverride != null)
        {
            return await QueryOverride(url, cancellationToken).ConfigureAwait(false);
        }

        using var request = new HttpRequestMessage(HttpMethod.Get, url);
        using var response = await SharedHttpClient.Instance.SendAsync(request, cancellationToken).ConfigureAwait(false);
        response.EnsureSuccessStatusCode();
        return await response.Content.ReadAsStringAsync().ConfigureAwait(false);
    }

    private readonly struct CtRow
    {
        public CtRow(
            string? issuerName,
            string? commonName,
            string? nameValue,
            string? serialNumber,
            string? id,
            DateTimeOffset? entryTimestampUtc,
            DateTimeOffset? notBeforeUtc,
            DateTimeOffset? notAfterUtc,
            string? tbsSha256)
        {
            IssuerName = issuerName;
            CommonName = commonName;
            NameValue = nameValue;
            SerialNumber = serialNumber;
            Id = id;
            EntryTimestampUtc = entryTimestampUtc;
            NotBeforeUtc = notBeforeUtc;
            NotAfterUtc = notAfterUtc;
            TbsSha256 = tbsSha256;
        }

        public string? IssuerName { get; }
        public string? CommonName { get; }
        public string? NameValue { get; }
        public string? SerialNumber { get; }
        public string? Id { get; }
        public DateTimeOffset? EntryTimestampUtc { get; }
        public DateTimeOffset? NotBeforeUtc { get; }
        public DateTimeOffset? NotAfterUtc { get; }
        public string? TbsSha256 { get; }
    }

    private bool ParseCtJson(
        string json,
        Dictionary<string, CtCertificateAggregate> certs,
        InternalLogger? logger,
        KnownCertificates? known = null)
    {
        if (string.IsNullOrWhiteSpace(json))
        {
            return false;
        }

        using var doc = JsonDocument.Parse(json);
        if (doc.RootElement.ValueKind != JsonValueKind.Array)
        {
            throw new JsonException("CT response root element must be an array.");
        }

        foreach (var item in doc.RootElement.EnumerateArray())
        {
            if (!ProcessRow(ReadCtRow(item), certs, known))
            {
                break;
            }
        }

        logger?.WriteVerbose("CT timeline processed {0} row(s), {1} unique certificate(s) for {2}", CertificateObservationCount, certs.Count, Subject);
        return true;
    }

    // Returns false once the row limit is reached. Statistics are computed afterwards from the merged certificates.
    private bool ProcessRow(CtRow row, Dictionary<string, CtCertificateAggregate> certs, KnownCertificates? known = null)
    {
        if (!TryStartNextCtObservation())
        {
            return false;
        }

        if (known?.TryMerge(row) == true)
        {
            return true;
        }

        UpdateFirstAndLastSeen(row.EntryTimestampUtc);
        AddOrMergeCertificate(row, certs);
        return true;
    }

    private async Task<bool> QueryProviderAsync(
        ICtCertificateTransparencyProvider provider,
        Dictionary<string, CtCertificateAggregate> certs,
        InternalLogger? logger,
        CancellationToken cancellationToken)
    {
        var query = CtCertificateQuery.ForDomainTreeCertificates(Subject!, requireFullCertificate: false);
        bool morePages = false;
        await foreach (var page in provider.QueryPagesAsync(query, null, ProviderMaxPages, cancellationToken).ConfigureAwait(false))
        {
            // The provider's own "more" flag decides; without a token the pager stops, but the history is still partial.
            morePages = page.HasMore;
            foreach (var record in page.Certificates)
            {
                // Issuance is dated by the first CT observation; a later re-observation only moves "last seen".
                DateTimeOffset? issued = record.TracksFirstObservation
                    ? record.FirstEntryTimestampUtc
                    : record.FirstEntryTimestampUtc ?? record.EntryTimestampUtc;
                var row = new CtRow(
                    record.Issuer,
                    CommonNameFrom(record.Subject) ?? record.DnsNames.FirstOrDefault(),
                    record.DnsNames.Count > 0 ? string.Join("\n", record.DnsNames) : null,
                    record.SerialNumber,
                    record.Sha256Fingerprint ?? record.ProviderCertificateId,
                    issued,
                    record.NotBeforeUtc,
                    record.NotAfterUtc,
                    record.TbsSha256);
                if (record.EntryTimestampUtc.HasValue && record.EntryTimestampUtc != issued)
                {
                    // A later re-observation moves "last seen" only; it says nothing about when the domain was first seen.
                    if (!LastSeenUtc.HasValue || record.EntryTimestampUtc.Value > LastSeenUtc.Value)
                    {
                        LastSeenUtc = record.EntryTimestampUtc.Value;
                    }
                }
                if (!ProcessRow(row, certs))
                {
                    logger?.WriteVerbose("CT timeline from {0} capped for {1}", provider.ProviderId, Subject);
                    return true;
                }
            }
        }

        // Stopping at the page limit with more pages left means the earliest entries may be missing.
        if (morePages)
        {
            ResultsCapped = true;
        }

        logger?.WriteVerbose("CT timeline from {0} processed {1} row(s), {2} unique certificate(s) for {3}", provider.ProviderId, CertificateObservationCount, certs.Count, Subject);
        return true;
    }

    private static string? CommonNameFrom(string? subject)
    {
        if (string.IsNullOrWhiteSpace(subject))
        {
            return null;
        }

        foreach (var part in subject!.Split(','))
        {
            var trimmed = part.Trim();
            if (trimmed.StartsWith("CN=", StringComparison.OrdinalIgnoreCase))
            {
                return trimmed.Substring(3).Trim();
            }
        }

        return subject;
    }

    private bool RowLimitReached => MaxCtRowsToProcess > 0 && CertificateObservationCount >= MaxCtRowsToProcess;

    private bool TryStartNextCtObservation()
    {
        if (RowLimitReached)
        {
            ResultsCapped = true;
            return false;
        }

        CertificateObservationCount++;
        return true;
    }

    private static CtRow ReadCtRow(JsonElement item)
    {
        var issuerName = GetIssuerName(item);
        var commonName = GetCommonName(item);
        var nameValue = GetNameValue(item);
        var serial = GetString(item, "serial_number");
        var id = GetString(item, "id") ?? GetString(item, "min_cert_id");

        var entryTs = ParseTimestamp(GetString(item, "entry_timestamp") ?? GetString(item, "not_before"));
        var notBefore = ParseTimestamp(GetString(item, "not_before"));
        var notAfter = ParseTimestamp(GetString(item, "not_after"));

        return new CtRow(
            issuerName: issuerName,
            commonName: commonName,
            nameValue: nameValue,
            serialNumber: serial,
            id: id,
            entryTimestampUtc: entryTs,
            notBeforeUtc: notBefore,
            notAfterUtc: notAfter,
            tbsSha256: GetString(item, "tbs_sha256"));
    }

    private void UpdateFirstAndLastSeen(DateTimeOffset? entryTimestampUtc)
    {
        if (!entryTimestampUtc.HasValue)
        {
            return;
        }

        var entry = entryTimestampUtc.Value;
        if (!FirstSeenUtc.HasValue || entry < FirstSeenUtc.Value)
        {
            FirstSeenUtc = entry;
        }
        if (!LastSeenUtc.HasValue || entry > LastSeenUtc.Value)
        {
            LastSeenUtc = entry;
        }
    }

    // Past the unique-certificate cap, new issuances are skipped but later entries of retained ones (for example
    // the precertificate of a final certificate already read) are still merged.
    private void AddOrMergeCertificate(CtRow row, Dictionary<string, CtCertificateAggregate> certs)
    {
        var key = BuildCertificateKey(row);
        if (string.IsNullOrWhiteSpace(key))
        {
            return;
        }

        if (!certs.TryGetValue(key, out var cert))
        {
            if (MaxUniqueCertificates > 0 && certs.Count >= MaxUniqueCertificates)
            {
                ResultsCapped = true;
                return;
            }

            cert = new CtCertificateAggregate { Key = key };
            certs[key] = cert;
        }

        cert.Merge(row);
    }

    // Every count below is per issuance, after the CT entries of one certificate were merged.
    private void ApplyCertificateStatistics(DateTimeOffset nowUtc, IReadOnlyCollection<CtCertificateAggregate> certs)
    {
        var issuerCounts = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
        var bucketAgg = new Dictionary<int, CtBucketAggregate>();

        foreach (var cert in certs)
        {
            cert.ValidityStatus = GetValidityStatus(nowUtc, cert.NotBeforeUtc, cert.NotAfterUtc);
            UpdateIssuerCounts(issuerCounts, cert.IssuerName);
            IncrementValidityCounters(cert.ValidityStatus);

            if (cert.Wildcard)
            {
                WildcardCertificateCount++;
            }

            if (cert.EntryTimestampUtc.HasValue)
            {
                UpdateIssuedCountersAndTimeline(nowUtc, cert.EntryTimestampUtc.Value, cert.IssuerName, bucketAgg);
            }
            else
            {
                UndatedCertificateCount++;
            }
        }

        IssuerCounts = issuerCounts;
        UniqueCertificateCount = certs.Count;
        Timeline = BuildTimeline(bucketAgg);
        RecentCertificates = BuildRecent(certs, MaxRecentCertificates);
        RenewalSeries = CertificateRenewalCadenceAnalyzer.Analyze(
            certs.Select(cert => new CertificateIssuance
            {
                Name = SeriesName(cert, Subject),
                Issuer = cert.IssuerName,
                NotBeforeUtc = cert.NotBeforeUtc,
                NotAfterUtc = cert.NotAfterUtc,
                LoggedUtc = cert.EntryTimestampUtc,
                Domain = Subject
            }),
            nowUtc,
            RenewalCadenceOptions);
    }

    private static void UpdateIssuerCounts(Dictionary<string, int> issuerCounts, string? issuerName)
    {
        var key = (issuerName ?? string.Empty).Trim();
        if (key.Length == 0)
        {
            return;
        }

        issuerCounts[key] = issuerCounts.TryGetValue(key, out var c) ? c + 1 : 1;
    }

    private void IncrementValidityCounters(CtCertificateValidityStatus status)
    {
        switch (status)
        {
            case CtCertificateValidityStatus.Active:
                ActiveCertificateCount++;
                break;
            case CtCertificateValidityStatus.Expired:
                ExpiredCertificateCount++;
                break;
            case CtCertificateValidityStatus.NotYetValid:
                NotYetValidCertificateCount++;
                break;
        }
    }

    private void UpdateIssuedCountersAndTimeline(
        DateTimeOffset nowUtc,
        DateTimeOffset entryTimestampUtc,
        string? issuerName,
        Dictionary<int, CtBucketAggregate> bucketAgg)
    {
        var age = nowUtc - entryTimestampUtc;
        if (age <= TimeSpan.FromDays(7))
        {
            IssuedLast7Days++;
        }
        if (age <= TimeSpan.FromDays(30))
        {
            IssuedLast30Days++;
        }

        var ym = YearMonthKey(entryTimestampUtc);
        if (ym <= 0)
        {
            return;
        }

        if (!bucketAgg.TryGetValue(ym, out var b))
        {
            b = new CtBucketAggregate(ym);
            bucketAgg[ym] = b;
        }

        b.UniqueCertificates++;
        var issuerKey = (issuerName ?? string.Empty).Trim();
        if (issuerKey.Length > 0)
        {
            b.Issuers.Add(issuerKey);
        }
    }

    private static CtCertificateValidityStatus GetValidityStatus(DateTimeOffset nowUtc, DateTimeOffset? notBefore, DateTimeOffset? notAfter)
    {
        if (notBefore.HasValue && nowUtc < notBefore.Value)
        {
            return CtCertificateValidityStatus.NotYetValid;
        }

        if (notAfter.HasValue && nowUtc > notAfter.Value)
        {
            return CtCertificateValidityStatus.Expired;
        }

        if (notBefore.HasValue && notAfter.HasValue && nowUtc >= notBefore.Value && nowUtc <= notAfter.Value)
        {
            return CtCertificateValidityStatus.Active;
        }

        // Best-effort: if we have only one bound, infer.
        if (!notBefore.HasValue && notAfter.HasValue)
        {
            return nowUtc <= notAfter.Value ? CtCertificateValidityStatus.Active : CtCertificateValidityStatus.Expired;
        }
        if (notBefore.HasValue && !notAfter.HasValue)
        {
            return nowUtc >= notBefore.Value ? CtCertificateValidityStatus.Active : CtCertificateValidityStatus.NotYetValid;
        }

        return CtCertificateValidityStatus.Unknown;
    }

    // Keeps the most recent MaxTimelineBuckets months.
    private IReadOnlyList<CtTimelineBucket> BuildTimeline(Dictionary<int, CtBucketAggregate> agg)
    {
        if (agg.Count == 0)
        {
            return Array.Empty<CtTimelineBucket>();
        }

        IEnumerable<CtBucketAggregate> buckets = agg.Values.OrderBy(x => x.YearMonthKey);
        if (MaxTimelineBuckets > 0 && agg.Count > MaxTimelineBuckets)
        {
            // Only the displayed months are trimmed; every certificate was still read and counted.
            TimelineTruncated = true;
            buckets = buckets.Skip(agg.Count - MaxTimelineBuckets);
        }

        return buckets
            .Select(x => new CtTimelineBucket
            {
                Year = x.Year,
                Month = x.Month,
                UniqueCertificates = x.UniqueCertificates,
                DistinctIssuers = x.Issuers.Count
            })
            .ToList();
    }

    // A certificate's series is the name it is issued for under the analyzed domain: its common name when that belongs to
    // the domain, else the first SAN that does. A certificate shared with another domain is still found under this one.
    private static string SeriesName(CtCertificateAggregate cert, string? domain)
    {
        bool Under(string name) => domain != null && (name.Equals(domain, StringComparison.OrdinalIgnoreCase) || name.EndsWith("." + domain, StringComparison.OrdinalIgnoreCase));
        if (cert.CommonName.Length > 0 && Under(cert.CommonName)) return cert.CommonName;
        string? san = cert.Names.FirstOrDefault(Under);
        if (san != null) return san;
        return cert.CommonName.Length > 0 ? cert.CommonName : cert.Names.FirstOrDefault() ?? string.Empty;
    }

    private static IReadOnlyList<CtCertificateSample> BuildRecent(IEnumerable<CtCertificateAggregate> certs, int take)
    {
        if (take <= 0)
        {
            return Array.Empty<CtCertificateSample>();
        }

        return certs
            .Where(c => c.EntryTimestampUtc.HasValue)
            .OrderByDescending(c => c.EntryTimestampUtc)
            .Take(take)
            .Select(c => new CtCertificateSample
            {
                EntryTimestampUtc = c.EntryTimestampUtc,
                NotAfterUtc = c.NotAfterUtc,
                IssuerName = c.IssuerName,
                CommonName = c.CommonName,
                SerialNumber = c.SerialNumber,
                ValidityStatus = c.ValidityStatus,
                Wildcard = c.Wildcard,
                EntryIds = c.EntryIds.ToArray()
            })
            .ToList();
    }

    // One issuance, merged from every CT entry that records it (for example a precertificate and its final certificate).
    private sealed class CtCertificateAggregate
    {
        public string Key { get; init; } = string.Empty;
        public string IssuerName { get; private set; } = string.Empty;
        public string CommonName { get; private set; } = string.Empty;
        public string SerialNumber { get; private set; } = string.Empty;
        public DateTimeOffset? EntryTimestampUtc { get; private set; }
        public DateTimeOffset? NotBeforeUtc { get; private set; }
        public DateTimeOffset? NotAfterUtc { get; private set; }
        public CtCertificateValidityStatus ValidityStatus { get; set; }
        public bool Wildcard { get; private set; }
        public List<string> Names { get; } = new();
        private static readonly char[] NameSeparator = { '\n' };
        public List<string> EntryIds { get; } = new();

        public void Merge(CtRow row)
        {
            if (IssuerName.Length == 0 && !string.IsNullOrWhiteSpace(row.IssuerName))
            {
                IssuerName = row.IssuerName!;
            }
            if (CommonName.Length == 0 && !string.IsNullOrWhiteSpace(row.CommonName))
            {
                CommonName = row.CommonName!;
            }
            if (SerialNumber.Length == 0 && !string.IsNullOrWhiteSpace(row.SerialNumber))
            {
                SerialNumber = row.SerialNumber!.Trim();
            }

            // The issuance dates from its first CT entry; the precertificate is usually logged before the final certificate.
            if (row.EntryTimestampUtc.HasValue && (!EntryTimestampUtc.HasValue || row.EntryTimestampUtc.Value < EntryTimestampUtc.Value))
            {
                EntryTimestampUtc = row.EntryTimestampUtc;
            }

            NotBeforeUtc ??= row.NotBeforeUtc;
            NotAfterUtc ??= row.NotAfterUtc;
            Wildcard |= DetectWildcard(row.CommonName, row.NameValue);
            if (!string.IsNullOrWhiteSpace(row.NameValue))
            {
                foreach (string name in row.NameValue!.Split(NameSeparator))
                {
                    string trimmed = name.Trim();
                    if (trimmed.Length > 0 && !Names.Contains(trimmed, StringComparer.OrdinalIgnoreCase)) Names.Add(trimmed);
                }
            }

            var id = (row.Id ?? string.Empty).Trim();
            if (id.Length > 0 && !EntryIds.Contains(id, StringComparer.OrdinalIgnoreCase))
            {
                EntryIds.Add(id);
            }
        }
    }

    private sealed class CtBucketAggregate
    {
        public CtBucketAggregate(int yearMonthKey)
        {
            YearMonthKey = yearMonthKey;
            Year = yearMonthKey / 100;
            Month = yearMonthKey % 100;
        }

        public int YearMonthKey { get; }
        public int Year { get; }
        public int Month { get; }
        public int UniqueCertificates { get; set; }
        public HashSet<string> Issuers { get; } = new(StringComparer.OrdinalIgnoreCase);
    }
}

/// <summary>Validity status for a CT-observed certificate.</summary>
public enum CtCertificateValidityStatus
{
    /// <summary>Provides ct timeline bucket functionality.</summary>
    Unknown = 0,
    /// <summary>Provides ct timeline bucket functionality.</summary>
    Active = 1,
    /// <summary>Provides ct timeline bucket functionality.</summary>
    Expired = 2,
    /// <summary>Provides ct timeline bucket functionality.</summary>
    NotYetValid = 3
}

/// <summary>Monthly bucket for CT entries.</summary>
public sealed class CtTimelineBucket
{
    /// <summary>Gets or sets the year value.</summary>
    public int Year { get; init; }
    /// <summary>Gets or sets the month value.</summary>
    public int Month { get; init; }
    /// <summary>Gets or sets the unique certificates value.</summary>
    public int UniqueCertificates { get; init; }
    /// <summary>Gets or sets the distinct issuers value.</summary>
    public int DistinctIssuers { get; init; }

    /// <summary>Converts this value to string.</summary>
    public override string ToString()
    {
        if (Year <= 0 || Month <= 0) return "-";
        return Year.ToString("0000", CultureInfo.InvariantCulture) + "-" + Month.ToString("00", CultureInfo.InvariantCulture);
    }
}

/// <summary>Sample row for recent CT certificates.</summary>
public sealed class CtCertificateSample
{
    /// <summary>Gets or sets the entry timestamp utc value.</summary>
    public DateTimeOffset? EntryTimestampUtc { get; init; }
    /// <summary>Gets or sets the not after utc value.</summary>
    public DateTimeOffset? NotAfterUtc { get; init; }
    /// <summary>Gets or sets the issuer name value.</summary>
    public string IssuerName { get; init; } = string.Empty;
    /// <summary>Gets or sets the common name value.</summary>
    public string CommonName { get; init; } = string.Empty;
    /// <summary>Serial number as reported by the CT source, when it reports one.</summary>
    public string SerialNumber { get; init; } = string.Empty;
    /// <summary>Gets or sets the validity status value.</summary>
    public CtCertificateValidityStatus ValidityStatus { get; init; }
    /// <summary>Gets or sets the wildcard value.</summary>
    public bool Wildcard { get; init; }
    /// <summary>
    /// CT source ids of the entries that record this issuance. A precertificate and its final certificate are two
    /// entries of one certificate, so they share one sample and are counted once.
    /// </summary>
    public IReadOnlyList<string> EntryIds { get; init; } = Array.Empty<string>();
}
