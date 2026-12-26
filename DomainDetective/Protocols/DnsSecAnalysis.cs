using DnsClientX;
using DomainDetective.Protocols;
using System;
using System.Collections.Generic;
using System.Linq;
using System.Net.Http;
using System.Net.Sockets;
using System.IO;
using System.Text.Json;
using System.Text;
using System.Globalization;
using System.Threading;
using System.Threading.Tasks;
using System.Xml.Linq;
using System.Xml;

namespace DomainDetective {
    /// <summary>
    /// Provides DNSSEC validation utilities for a domain.
    /// </summary>
    /// <para>Part of the DomainDetective project.</para>
    /// <remarks>
    /// Using dnsclientx the full DNSSEC chain is retrieved and validated
    /// against DS records from the parent zone.
    /// </remarks>
    public partial class DnsSecAnalysis : IHasAssessments {
        /// <summary>Gets or sets the subject value.</summary>
        public string? Subject { get; set; }
        /// <summary>Gets whether DnsClientX actually performed local validation for the subject response.</summary>
        public bool UsedLocalValidation => string.Equals(
            ValidationMethod, "DnsClientXLocalValidation", StringComparison.Ordinal);
        /// <summary>Optional full-response DNS override used by browser-safe callers.</summary>
        public Func<string, DnsRecordType, CancellationToken, Task<DnsResponse>>? QueryDnsResponseOverride { private get; set; }
        private readonly List<string> _mismatchSummary = new();
        private readonly List<string> _warnings = new();
        private readonly List<string> _metadataQueryFailures = new();
        private TimeSpan _queryTimeout = TimeSpan.FromSeconds(5);
        private SemaphoreSlim? _queryAdmissionGate;

        /// <summary>Whether all optional DNSSEC metadata queries completed without query or analysis budget failures.</summary>
        public bool MetadataQueriesComplete { get; private set; }

        /// <summary>Unavailable metadata queries and their failure reasons. Subject validation remains separately represented by ValidationStatus.</summary>
        public IReadOnlyList<string> MetadataQueryFailures => _metadataQueryFailures;

        /// <summary>
        /// Gets a list describing mismatches encountered while validating the
        /// DNSSEC chain.
        /// </summary>
        public IReadOnlyList<string> MismatchSummary => _mismatchSummary;
        /// <summary>Collection of warning messages.</summary>
        public IReadOnlyList<string> Warnings => _warnings;
        /// <summary>Gets the DS records returned for the domain.</summary>
        public IReadOnlyList<string> DsRecords { get; private set; } = new List<string>();

        /// <summary>Whether the DS lookup was answered, so that an empty <see cref="DsRecords"/> means that there are none.</summary>
        public bool DsRecordsRead { get; private set; }

        /// <summary>Gets the DNSKEY records returned for the domain.</summary>
        public IReadOnlyList<string> DnsKeys { get; private set; } = new List<string>();

        /// <summary>Gets the DNSSEC signatures returned for the domain.</summary>
        public IReadOnlyList<string> Signatures { get; private set; } = new List<string>();

        /// <summary>Structured RRSIG records returned for the domain.</summary>
        public IReadOnlyList<RrsigInfo> Rrsigs { get; private set; } = new List<RrsigInfo>();

        /// <summary>Gets a value indicating whether the DNSKEY query returned authentic data.</summary>
        public bool AuthenticData { get; private set; }

        /// <summary>Gets a value indicating whether the DS query returned authentic data.</summary>
        public bool DsAuthenticData { get; private set; }

        /// <summary>Gets a value indicating whether the DS record matches the DNSKEY.</summary>
        public bool DsMatch { get; private set; }

        /// <summary>Gets the closest enclosing signed zone: the one whose DNSKEY RRset was evaluated, or a broken one with DS records but no keys.</summary>
        public string? ValidatedZone { get; private set; }

        /// <summary>Gets a value indicating whether a response for the requested subject carried authenticated-data evidence.</summary>
        public bool SubjectAuthenticData { get; private set; }
        /// <summary>Authenticated records belonging to the requested owner, with their owner identity retained.</summary>
        internal IReadOnlyList<DnsAnswer> ValidatedSubjectRecords { get; private set; } = Array.Empty<DnsAnswer>();

        /// <summary>Describes the evidence used for the DNSSEC result.</summary>
        public string ValidationMethod { get; private set; } = string.Empty;

        /// <summary>Gets the evidence-backed DNSSEC state for the requested subject.</summary>
        public DnssecValidationStatus ValidationStatus { get; private set; }

        /// <summary>Gets a value indicating whether the full DNSSEC chain is valid.</summary>
        public bool ChainValid { get; private set; }

        /// <summary>Gets the TTL values for each parent DS record.</summary>
        public IReadOnlyList<int> DsTtls { get; private set; } = new List<int>();

        /// <summary>Gets the key tag of the root trust anchor.</summary>
        public int RootKeyTag { get; private set; }

        /// <summary>Threshold for raising key expiration warnings.</summary>
        public TimeSpan KeyExpirationWarningThreshold { get; set; } = TimeSpan.FromDays(30);

        /// <summary>Indicates whether any key expires soon.</summary>
        public bool KeyExpiresSoon { get; private set; }

        /// <summary>Expiration date for the root trust anchor.</summary>
        public DateTimeOffset? RootAnchorExpiration { get; private set; }

        /// <summary>Structured assessments captured during DNSSEC validation.</summary>
        public List<Assessment> Assessments { get; } = new();
        /// <summary>Represents the recommendations value.</summary>
        public IReadOnlyList<RecommendationAdvice> Recommendations => RecommendationEngine.From(Assessments);

        private static readonly HttpClient _client;

        static DnsSecAnalysis()
        {
            _client = Helpers.HttpClientPlatformFactory.CreateRedirectClient();
            // _client is used for non-DNS HTTP fetches (e.g., trust anchors)
        }

        /// <summary>
        /// Performs DNSSEC validation for the specified domain.
        /// </summary>
        /// <param name="domainName">Domain to validate.</param>
        /// <param name="logger">Logger used for diagnostics.</param>
        /// <param name="dnsConfiguration">Optional DNS configuration.</param>
        /// <param name="ct">Cancellation token.</param>
        public Task Analyze(string domainName, InternalLogger? logger, DnsConfiguration? dnsConfiguration = null, CancellationToken ct = default) {
            return AnalyzeRecord(domainName, DnsRecordType.SOA, logger, dnsConfiguration, ct, inspectZone: true);
        }

        /// <summary>Validates DNSSEC evidence for the requested subject RRset, and with <paramref name="inspectZone"/> also the records and name servers of its zone.</summary>
        internal async Task AnalyzeRecord(string domainName, DnsRecordType subjectRecordType, InternalLogger? logger, DnsConfiguration? dnsConfiguration = null, CancellationToken ct = default, bool inspectZone = false) {
            ct.ThrowIfCancellationRequested();
            _queryTimeout = dnsConfiguration?.DnsSecQueryTimeout ?? TimeSpan.FromSeconds(5);
            _queryAdmissionGate = dnsConfiguration?.QueryAdmissionGate;
            var analysisTimeout = dnsConfiguration?.DnsSecAnalysisTimeout ?? TimeSpan.FromSeconds(15);
            if (_queryTimeout <= TimeSpan.Zero) { throw new ArgumentOutOfRangeException(nameof(DnsConfiguration.DnsSecQueryTimeout)); }
            if (analysisTimeout <= TimeSpan.Zero) { throw new ArgumentOutOfRangeException(nameof(DnsConfiguration.DnsSecAnalysisTimeout)); }
            using var deadline = CancellationTokenSource.CreateLinkedTokenSource(ct);
            deadline.CancelAfter(analysisTimeout);
            var effectiveLogger = logger ?? new InternalLogger();
            AssessmentCollector.StartRun(this, ct);
            using var collector = AssessmentCollector.ForAnalysis(effectiveLogger, this, category: "DNSSEC", target: domainName);
            try {
                await AnalyzeRecordCore(domainName, subjectRecordType, effectiveLogger, dnsConfiguration, inspectZone, deadline.Token).ConfigureAwait(false);
                deadline.Token.ThrowIfCancellationRequested();
                ct.ThrowIfCancellationRequested();
            } catch (OperationCanceledException) when (!ct.IsCancellationRequested && deadline.IsCancellationRequested) {
                MetadataQueriesComplete = false;
                _metadataQueryFailures.Add("DNSSEC analysis budget exhausted; remaining metadata was not checked.");
                if (ValidationStatus == DnssecValidationStatus.NotChecked) {
                    ValidationStatus = DnssecValidationStatus.Indeterminate;
                    _mismatchSummary.Add("DNSSEC analysis budget exhausted before subject validation completed.");
                }
                effectiveLogger.WriteInformationCode("DNSSEC.Analysis.Incomplete", "DNSSEC analysis budget exhausted; evidence is incomplete.");
            } finally {
                _queryAdmissionGate = null;
            }
        }

        private async Task AnalyzeRecordCore(string domainName, DnsRecordType subjectRecordType, InternalLogger? logger,
            DnsConfiguration? dnsConfiguration, bool inspectZone, CancellationToken ct) {
            var effectiveLogger = logger ?? new InternalLogger();
            Subject = domainName;
            Func<string, DnsRecordType, CancellationToken, Task<DnsResponse>>? responseOverride =
                QueryDnsResponseOverride ?? dnsConfiguration?.QueryDnsResponseOverride;
            DnsEndpoint[] endpoints = dnsConfiguration?.DnsEndpoints.Count > 0
                ? dnsConfiguration.DnsEndpoints.Distinct().ToArray()
                : new[] { dnsConfiguration?.DnsEndpoint ?? DnsEndpoint.System };
            using DnsMultiResolver? validationResolver = responseOverride == null
                ? CreateResolver(endpoints, dnsConfiguration, validateDnsSec: true)
                : null;

            ResetValidationState();
            DnsResponse subjectResponse = await Resolve(
                validationResolver, domainName, subjectRecordType, responseOverride, ct, isSubject: true).ConfigureAwait(false);

            SubjectAuthenticData = subjectResponse.AuthenticData;
            AuthenticData = subjectResponse.AuthenticData;
            ValidationMethod = subjectResponse.DnsSecValidationAttempted
                ? "DnsClientXLocalValidation"
                : "DnsClientXValidationNotAvailable";
            ValidationStatus = MapValidationStatus(subjectResponse.DnsSecValidationStatus);
            if (ValidationStatus == DnssecValidationStatus.NotChecked &&
                (!string.IsNullOrEmpty(subjectResponse.Error) || subjectResponse.Status == DnsResponseCode.ServerFailure)) {
                ValidationStatus = DnssecValidationStatus.Indeterminate;
            }
            ChainValid = subjectResponse.DnsSecValidationStatus == DnsSecValidationStatus.Secure;
            if (ChainValid) ValidatedSubjectRecords = (subjectRecordType == DnsRecordType.TLSA
                    ? DANEAnalysis.BindServiceTlsaAnswers(domainName, subjectResponse)
                    : (subjectResponse.Answers ?? Array.Empty<DnsAnswer>())
                        .Where(answer => answer.Type == subjectRecordType
                            && string.Equals(answer.Name?.TrimEnd('.'), domainName.TrimEnd('.'), StringComparison.OrdinalIgnoreCase)))
                .Select(answer => new DnsAnswer { Name = answer.Name, Type = answer.Type, DataRaw = answer.Data ?? answer.DataRaw })
                .ToArray();
            DsMatch = ChainValid;

            string validationMessage = string.IsNullOrWhiteSpace(subjectResponse.DnsSecValidationMessage)
                ? subjectResponse.Error ?? "DnsClientX did not return a local DNSSEC validation result."
                : subjectResponse.DnsSecValidationMessage;
            if (!ChainValid) {
                _mismatchSummary.Add(validationMessage);
                string code = ValidationStatus == DnssecValidationStatus.Bogus
                    ? DnssecCodes.DsMismatch
                    : DnssecCodes.DnskeyNotAuthenticated;
                effectiveLogger.WriteWarningCode(code, "DNSSEC {0} for {1}: {2}",
                    ValidationStatus, domainName, validationMessage);
            }

            // Validating resolvers withhold the records of a broken zone unless they are told not to check them.
            // They then leave out the AD flag, so this is not done for other zones.
            using DnsMultiResolver? metadataResolver = responseOverride == null
                ? CreateResolver(endpoints, dnsConfiguration, validateDnsSec: false,
                    checkingDisabled: ValidationStatus is not (DnssecValidationStatus.Secure or DnssecValidationStatus.Insecure))
                : null;
            var current = domainName.TrimEnd('.');
            DnsResponse? dnskeyResponse = null;
            while (!string.IsNullOrWhiteSpace(current)) {
                DnsResponse candidateResponse = await Resolve(
                    metadataResolver, current, DnsRecordType.DNSKEY, responseOverride, ct).ConfigureAwait(false);
                List<string> candidateKeys = Values(candidateResponse, DnsRecordType.DNSKEY);
                // DS records show that a broken zone starts here, although its keys are missing.
                if (candidateKeys.Count > 0 || ValidationStatus == DnssecValidationStatus.Bogus
                    && Values(await Resolve(metadataResolver, current, DnsRecordType.DS, responseOverride, ct, optional: true).ConfigureAwait(false), DnsRecordType.DS).Count > 0) {
                    ValidatedZone = current;
                    dnskeyResponse = candidateResponse;
                    DnsKeys = candidateKeys;
                    break;
                }

                int separator = current.IndexOf('.');
                if (separator < 0 || separator == current.Length - 1) break;
                current = current.Substring(separator + 1);
            }
            bool zoneKnown = _metadataQueryFailures.Count == 0;

            if (dnskeyResponse != null && !string.IsNullOrWhiteSpace(ValidatedZone)) {
                Signatures = Values(dnskeyResponse, DnsRecordType.RRSIG);
                Rrsigs = Signatures.Select(ParseRrsig).ToList();
                CheckSignatureExpirations(ValidatedZone!, effectiveLogger);

                int failures = _metadataQueryFailures.Count;
                (List<string> records, int ttl, bool ad) ds = await FetchDsRecordsWithFallback(
                    ValidatedZone!, metadataResolver, responseOverride, ct).ConfigureAwait(false);
                DsRecords = ds.records;
                DsRecordsRead = _metadataQueryFailures.Count == failures;
                DsTtls = ds.ttl > 0 ? new[] { ds.ttl } : Array.Empty<int>();
                DsAuthenticData = ds.ad;
                InspectDsMetadata(ValidatedZone!, effectiveLogger);
            }

            ApplyTrustAnchorMetadata(DnsSecTrustAnchors.Current, DateTimeOffset.UtcNow, effectiveLogger);
            effectiveLogger.WriteVerbose("DNSSEC validation for {0}: {1}, chain valid: {2}",
                domainName, ValidationStatus, ChainValid);

            // The closest signed zone above an unsigned name, such as com above example.com, is not the zone of that name.
            string? ownZone = ValidationStatus is DnssecValidationStatus.Secure or DnssecValidationStatus.Bogus
                || string.Equals(ValidatedZone, domainName.TrimEnd('.'), StringComparison.OrdinalIgnoreCase) ? ValidatedZone : null;

            // Check NSEC3/NSEC3PARAM for Opt-Out usage (risk advisory)
            try {
                bool hasOptOut = await HasNsec3OptOutAsync(
                    ownZone ?? domainName, metadataResolver, responseOverride, effectiveLogger, ct).ConfigureAwait(false);
                if (hasOptOut) {
                    effectiveLogger.WriteWarningCode(DnssecCodes.Nsec3OptOutRisk, "Zone uses NSEC3 Opt-Out");
                }
            } catch (Exception ex) when (IsNonFatalDnssecProbeException(ex, ct)) {
                _metadataQueryFailures.Add($"{domainName} NSEC3/NSEC3PARAM: {ex.Message}");
                effectiveLogger.WriteDebug("NSEC3 Opt-Out check skipped: {0}", ex.Message);
            }

            if (ChainValid) {
                effectiveLogger.WriteInformationCode(DnssecCodes.SignaturesValid,
                    "DnsClientX locally verified the subject RRset signatures");
                effectiveLogger.WriteInformationCode(DnssecCodes.ChainValid,
                    "DnsClientX locally authenticated the DNSSEC chain to a bundled IANA root trust anchor");
            }

            // Positive posture: DS present at parent for the subject
            try {
                // An unsigned name below a signed zone, such as github.io below io, has no DS record of its own. After a failed
                // lookup the zone above may be found although the name is a zone itself.
                if (DsRecords != null && DsRecords.Count > 0
                    && (ChainValid && zoneKnown || string.Equals(ValidatedZone, domainName.TrimEnd('.'), StringComparison.OrdinalIgnoreCase)))
                {
                    effectiveLogger.WriteInformationCode(DnssecCodes.DsPresent, "DS record for {0} present at its parent zone", ValidatedZone ?? domainName);
                }
            } catch (Exception ex) when (IsNonFatalDnssecProbeException(ex, ct)) { /* non-fatal */ }

            if (inspectZone && ownZone is { } zone) {
                CdsRecords = Values(await Resolve(metadataResolver, zone, DnsRecordType.CDS, responseOverride, ct).ConfigureAwait(false), DnsRecordType.CDS);
                CdnskeyRecords = Values(await Resolve(metadataResolver, zone, DnsRecordType.CDNSKEY, responseOverride, ct).ConfigureAwait(false), DnsRecordType.CDNSKEY);
                InspectChildRecords(zone, effectiveLogger);
                await InspectNameServersAsync(zone, metadataResolver, responseOverride, effectiveLogger, ct).ConfigureAwait(false);
            }

            ct.ThrowIfCancellationRequested();
            MetadataQueriesComplete = _metadataQueryFailures.Count == 0;

        }

        private void ResetValidationState() {
            _mismatchSummary.Clear();
            _warnings.Clear();
            _metadataQueryFailures.Clear();
            MetadataQueriesComplete = false;
            KeyExpiresSoon = false;
            RootAnchorExpiration = null;
            ChainValid = false;
            DsMatch = false;
            AuthenticData = false;
            DsAuthenticData = false;
            SubjectAuthenticData = false;
            ValidatedZone = null;
            ValidationMethod = "DnsClientXLocalValidation";
            ValidationStatus = DnssecValidationStatus.NotChecked;
            ValidatedSubjectRecords = Array.Empty<DnsAnswer>();
            DnsKeys = Array.Empty<string>();
            Signatures = Array.Empty<string>();
            Rrsigs = Array.Empty<RrsigInfo>();
            DsRecords = Array.Empty<string>();
            DsRecordsRead = false;
            DsTtls = Array.Empty<int>();
            RootKeyTag = 0;
            NameServers = Array.Empty<DnssecNameServerResult>();
            CdsRecords = Array.Empty<string>();
            CdnskeyRecords = Array.Empty<string>();
            Nsec3Iterations = null;
        }

        internal static DnssecValidationStatus MapValidationStatus(DnsSecValidationStatus status) => status switch {
            DnsSecValidationStatus.Secure => DnssecValidationStatus.Secure,
            DnsSecValidationStatus.Insecure => DnssecValidationStatus.Insecure,
            DnsSecValidationStatus.Bogus => DnssecValidationStatus.Bogus,
            DnsSecValidationStatus.Indeterminate => DnssecValidationStatus.Indeterminate,
            _ => DnssecValidationStatus.NotChecked
        };

        private static List<string> Values(DnsResponse response, DnsRecordType type) {
            return (response.Answers ?? Array.Empty<DnsAnswer>())
                .Where(answer => answer.Type == type)
                .Select(answer => answer.Data ?? answer.DataRaw)
                .Where(value => !string.IsNullOrWhiteSpace(value))
                .ToList();
        }

        private void CheckSignatureExpirations(string zone, InternalLogger logger) {
            foreach (RrsigInfo signature in Rrsigs) {
                if (signature.Expiration == DateTimeOffset.MinValue ||
                    signature.Expiration - DateTimeOffset.UtcNow > KeyExpirationWarningThreshold) continue;
                double days = (signature.Expiration - DateTimeOffset.UtcNow).TotalDays;
                string message = string.Format(CultureInfo.InvariantCulture,
                    "RRSIG for {0} expires in {1:F0} days", zone, Math.Ceiling(days));
                logger.WriteWarningCode(DnssecCodes.RrsigExpiring, message);
                _warnings.Add(message);
                KeyExpiresSoon = true;
            }
        }

        internal void ApplyTrustAnchorMetadata(IReadOnlyList<DnsSecTrustAnchor> anchors,
            DateTimeOffset now, InternalLogger logger) {
            if (anchors == null) throw new ArgumentNullException(nameof(anchors));
            if (logger == null) throw new ArgumentNullException(nameof(logger));

            DnsSecTrustAnchor[] active = anchors
                .Where(anchor => anchor.IsValidAt(now))
                .OrderBy(anchor => anchor.ValidFrom ?? DateTimeOffset.MinValue)
                .ThenBy(anchor => anchor.KeyTag)
                .ToArray();
            if (active.Length > 0) {
                DnsSecTrustAnchor current = active[active.Length - 1];
                RootKeyTag = current.KeyTag;
                RootAnchorExpiration = current.ValidUntil;
            } else {
                DnsSecTrustAnchor[] expired = anchors
                    .Where(anchor => anchor.ValidUntil.HasValue && anchor.ValidUntil.Value <= now)
                    .OrderBy(anchor => anchor.ValidUntil)
                    .ToArray();
                if (expired.Length > 0) {
                    DnsSecTrustAnchor latest = expired[expired.Length - 1];
                    RootKeyTag = latest.KeyTag;
                    RootAnchorExpiration = latest.ValidUntil;
                }
            }

            if (!RootAnchorExpiration.HasValue) return;
            double days = (RootAnchorExpiration.Value - now).TotalDays;
            if (days <= 0) {
                string message = string.Format(CultureInfo.InvariantCulture,
                    "Root trust anchor expired {0:F0} days ago", Math.Ceiling(Math.Abs(days)));
                logger.WriteWarningCode(DnssecCodes.RootAnchorExpired, message);
                _warnings.Add(message);
                KeyExpiresSoon = true;
            } else if (days <= KeyExpirationWarningThreshold.TotalDays) {
                string message = string.Format(CultureInfo.InvariantCulture,
                    "Root trust anchor expires in {0:F0} days", Math.Ceiling(days));
                logger.WriteWarningCode(DnssecCodes.RootAnchorExpiring, message);
                _warnings.Add(message);
                KeyExpiresSoon = true;
            }
        }

        private void InspectDsMetadata(string zone, InternalLogger logger) {
            foreach (string record in DsRecords) {
                if (!IsDsDigestLengthValid(record)) {
                    logger.WriteWarningCode(DnssecCodes.DsDigestLengthUnexpected,
                        "DS record for {0} has an unsupported digest type or unexpected digest length", zone);
                }
                string[] parts = record.Split(new[] { ' ' }, StringSplitOptions.RemoveEmptyEntries);
                if (parts.Length < 2) continue;
                int algorithm = AlgorithmNumber(parts[1]);
                if (!DNSKeyAnalysis.IsValidAlgorithmNumber(algorithm)) {
                    logger.WriteWarningCode(DnssecCodes.DsAlgorithmUnknown,
                        "DS record for {0} contains unknown algorithm {1}", zone, parts[1]);
                } else if (DNSKeyAnalysis.IsDeprecatedAlgorithmNumber(algorithm)) {
                    logger.WriteWarningCode(DnssecCodes.DsAlgorithmDeprecated,
                        "DS record for {0} uses deprecated algorithm {1}", zone, parts[1]);
                }
            }
        }

        private async Task<bool> HasNsec3OptOutAsync(string domain, DnsMultiResolver? resolver,
            Func<string, DnsRecordType, CancellationToken, Task<DnsResponse>>? responseOverride,
            InternalLogger logger, CancellationToken ct) {
            foreach (DnsRecordType type in new[] { (DnsRecordType)51, (DnsRecordType)50 }) {
                DnsResponse response = await Resolve(
                    resolver, domain, type, responseOverride, ct).ConfigureAwait(false);
                if (type == DnsRecordType.NSEC3PARAM) {
                    InspectNsec3Parameters(domain, Values(response, type), logger);
                }
                foreach (string data in Values(response, type)) {
                    string[] parts = data.Split(new[] { ' ' }, StringSplitOptions.RemoveEmptyEntries);
                    if (parts.Length >= 2 && int.TryParse(parts[1], out int flags) && (flags & 0x01) != 0) {
                        return true;
                    }
                }
            }
            return false;
        }

        private async Task<(List<string> records, int ttl, bool ad)> FetchDsRecordsWithFallback(string domain, DnsMultiResolver? resolver, Func<string, DnsRecordType, CancellationToken, Task<DnsResponse>>? responseOverride, CancellationToken ct)
        {
            var resp = await Resolve(resolver, domain, DnsRecordType.DS, responseOverride, ct).ConfigureAwait(false);
            bool ad = resp.AuthenticData;
            List<string> records = new();
            int ttl = 0;
            foreach (var ans in resp.Answers ?? Array.Empty<DnsAnswer>()) {
                if (ans.Type == DnsRecordType.DS) {
                    var data = ans.Data ?? ans.DataRaw;
                    if (!string.IsNullOrWhiteSpace(data)) records.Add(data);
                    if (ttl == 0) ttl = ans.TTL;
                }
            }
            return (records, ttl, ad);
        }

        private static DnsMultiResolver CreateResolver(DnsEndpoint[] endpoints,
            DnsConfiguration? dnsConfiguration, bool validateDnsSec, bool checkingDisabled = false) {
            DnsResolverEndpoint[] resolverEndpoints = DnsResolverEndpointFactory.From(endpoints);
            return new DnsMultiResolver(resolverEndpoints, CreateResolverOptions(
                resolverEndpoints.Length, dnsConfiguration, validateDnsSec, checkingDisabled));
        }

        /// <summary>Creates DNSSEC resolver options while honoring the shared multi-resolver policy.</summary>
        internal static MultiResolverOptions CreateResolverOptions(int endpointCount,
            DnsConfiguration? dnsConfiguration, bool validateDnsSec, bool checkingDisabled = false) {
            return new MultiResolverOptions {
                Strategy = dnsConfiguration?.GetEffectiveMultiResolverStrategy()
                    ?? MultiResolverStrategy.SequentialFallback,
                MaxParallelism = dnsConfiguration?.GetEffectiveMultiResolverMaxParallelism(endpointCount) ?? 1,
                DefaultTimeout = dnsConfiguration?.DnsSecQueryTimeout ?? TimeSpan.FromSeconds(5),
                MaxConcurrency = dnsConfiguration?.ResolverMaxConcurrency,
                EnableResponseCache = dnsConfiguration?.EnableResponseCache ?? false,
                MaxCacheTtl = dnsConfiguration?.MaxCacheTtl,
                UserAgent = dnsConfiguration?.UserAgent ?? DnsConfiguration.DefaultUserAgent,
                RequestDnsSec = true,
                ValidateDnsSec = validateDnsSec,
                CheckingDisabled = checkingDisabled,
                TypedRecords = true
            };
        }

        private async Task<DnsResponse> Resolve(DnsMultiResolver? resolver, string name,
            DnsRecordType type,
            Func<string, DnsRecordType, CancellationToken, Task<DnsResponse>>? responseOverride,
            CancellationToken ct, bool isSubject = false, bool optional = false) {
            ct.ThrowIfCancellationRequested();
            using var deadline = CancellationTokenSource.CreateLinkedTokenSource(ct);
            deadline.CancelAfter(_queryTimeout);
            DnsResponse response;
            try {
                var admissionGate = _queryAdmissionGate;
                if (admissionGate != null) { await admissionGate.WaitAsync(deadline.Token).ConfigureAwait(false); }
                try {
                    if (responseOverride != null) {
                        response = await responseOverride(name, type, deadline.Token).ConfigureAwait(false);
                    } else {
                        if (resolver == null) {
                            throw new InvalidOperationException("A DNS resolver is required when no response override is configured.");
                        }
                        response = await resolver.QueryAsync(name, type, deadline.Token).ConfigureAwait(false);
                    }
                } finally { admissionGate?.Release(); }
                deadline.Token.ThrowIfCancellationRequested();
            } catch (OperationCanceledException) when (!ct.IsCancellationRequested && deadline.IsCancellationRequested) {
                response = new DnsResponse {
                    Status = DnsResponseCode.ServerFailure,
                    Error = "DNSSEC query budget exhausted; the RRset could not be validated."
                };
            } catch (Exception ex) when (!isSubject && IsNonFatalDnssecProbeException(ex, ct)) {
                response = new DnsResponse { Status = DnsResponseCode.ServerFailure, Error = ex.Message };
            }
            if (!isSubject && !optional && (!string.IsNullOrEmpty(response.Error)
                || response.Status != DnsResponseCode.NoError && response.Status != DnsResponseCode.NXDomain)) {
                MetadataQueriesComplete = false;
                _metadataQueryFailures.Add($"{name} {type}: {response.Error ?? response.Status.ToString()}");
            }
            return response;
        }

        private static bool IsNonFatalDnssecProbeException(Exception exception, CancellationToken cancellationToken) {
            if (exception is OperationCanceledException && cancellationToken.IsCancellationRequested) {
                return false;
            }

            return exception is HttpRequestException
                || exception is IOException
                || exception is InvalidOperationException
                || exception is ObjectDisposedException
                || exception is SocketException
                || exception is TaskCanceledException;
        }

        private static bool IsDsDigestLengthValid(string record) {
            var parts = record.Split(new[] { ' ' }, StringSplitOptions.RemoveEmptyEntries);
            if (parts.Length < 4 || !int.TryParse(parts[2], out int digestType)) {
                return true;
            }

            int expected = digestType switch {
                1 => 40,
                2 => 64,
                4 => 96,
                _ => -1,
            };

            return expected >= 0 && parts[3].Length == expected && DNSKeyAnalysis.IsHexadecimal(parts[3]);
        }

        /// <summary>
        /// Computes the DNSSEC key tag from a DNSKEY record through DnsClientX.
        /// </summary>
        /// <param name="dnskeyRecord">Full DNSKEY record string.</param>
        /// <returns>Key tag value or 0 if parsing fails.</returns>
        public static int ComputeKeyTag(string dnskeyRecord) {
            return DnsSecValidator.ComputeKeyTag(dnskeyRecord);
        }

        /// <summary>
        /// Maps DNS algorithm names to their numeric identifiers.
        /// </summary>
        /// <param name="name">Algorithm name.</param>
        /// <returns>Numeric algorithm identifier.</returns>
        private static int AlgorithmNumber(string name) {
            if (string.IsNullOrWhiteSpace(name)) {
                return 0;
            }

            if (int.TryParse(name, out int numeric)) {
                return DNSKeyAnalysis.IsValidAlgorithmNumber(numeric) ? numeric : 0;
            }

            return name.ToUpperInvariant() switch {
                "RSAMD5" => 1,
                "DH" => 2,
                "DSA" => 3,
                "ECC" => 4,
                "RSASHA1" => 5,
                "DSANSEC3SHA1" => 6,
                "RSASHA1NSEC3SHA1" => 7,
                "RSASHA256" => 8,
                "RSASHA512" => 10,
                "ECCGOST" => 12,
                "ECDSAP256SHA256" => 13,
                "ECDSAP384SHA384" => 14,
                "ED25519" => 15,
                "ED448" => 16,
                "SM2SM3" => 17,
                "MLDSA44" => 18,
                "MTLMLDSA44" => 19,
                "ECC-GOST12" => 23,
                "INDIRECT" => 252,
                "PRIVATEDNS" => 253,
                "PRIVATEOID" => 254,
                _ => 0,
            };
        }

        private static RrsigInfo ParseRrsig(string record) {
            if (string.IsNullOrWhiteSpace(record)) {
                return new RrsigInfo();
            }

            string[] parts = record.Split(new[] { ' ' }, StringSplitOptions.RemoveEmptyEntries);
            if (parts.Length < 7) {
                return new RrsigInfo();
            }

            DateTimeOffset inception = DateTimeOffset.MinValue;
            DateTimeOffset expiration = DateTimeOffset.MinValue;
            if (long.TryParse(parts[5], out long inc)) {
                inception = DateTimeOffset.FromUnixTimeSeconds(inc);
            } else if (DateTimeOffset.TryParseExact(parts[5], "yyyyMMddHHmmss", CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out var incDt)) {
                inception = incDt;
            }

            if (long.TryParse(parts[4], out long exp)) {
                expiration = DateTimeOffset.FromUnixTimeSeconds(exp);
            } else if (DateTimeOffset.TryParseExact(parts[4], "yyyyMMddHHmmss", CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out var expDt)) {
                expiration = expDt;
            }

            _ = int.TryParse(parts[6], out int keyTag);

            string algorithm = parts[1];
            if (int.TryParse(parts[1], out int algNum)) {
                string name = DNSKeyAnalysis.AlgorithmName(algNum);
                if (!string.IsNullOrEmpty(name)) {
                    algorithm = name;
                }
            }

            return new RrsigInfo {
                Algorithm = algorithm,
                KeyTag = keyTag,
                Inception = inception,
                Expiration = expiration,
            };
        }
    }
}
