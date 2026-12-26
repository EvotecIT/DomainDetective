using DnsClientX;
using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;

namespace DomainDetective {
    /// <summary>
    /// Analyzes DANE (TLSA) records for a domain.
    /// HTTPS service type (port 443) is assumed when none is provided.
    /// RFC 6698: The DNS-Based Authentication of Named Entities (DANE) Transport Layer Security (TLS) Protocol: TLSA
    /// https://datatracker.ietf.org/doc/html/rfc6698
    /// </summary>
    /// <para>Part of the DomainDetective project.</para>
    /// <remarks>
    /// DANE policies are evaluated by querying TLSA records for the specified
    /// host and port combination.
    /// </remarks>
    public partial class DANEAnalysis : IHasAssessments {
        /// <summary>Gets or sets the subject value.</summary>
        public string? Subject { get; set; }
        /// <summary>Optional override for DNS queries.</summary>
        public Func<string, DnsRecordType, Task<DnsAnswer[]>>? QueryDnsOverride { get; set; }
        /// <summary>Gets or sets the analysis results value.</summary>
        public List<DANERecordAnalysis> AnalysisResults { get; private set; } = new List<DANERecordAnalysis>();
        /// <summary>Gets or sets the number of records value.</summary>
        public int NumberOfRecords { get; private set; }
        /// <summary>Gets or sets the has duplicate records value.</summary>
        public bool HasDuplicateRecords { get; private set; }
        /// <summary>Gets or sets the has invalid records value.</summary>
        public bool HasInvalidRecords { get; set; }
        /// <summary>Gets a value indicating whether certificate association matching was attempted.</summary>
        public bool AssociationValidationPerformed => AnalysisResults.Any(result => result.AssociationMatchStatus != DaneAssociationMatchStatus.NotChecked);
        /// <summary>Gets a value indicating whether every syntactically valid TLSA record matched live certificate evidence.</summary>
        public bool AllCertificateAssociationsMatch => AssociationValidationPerformed &&
                                                       AnalysisResults.Where(result => result.ValidDANERecord)
                                                           .All(result => result.AssociationMatchStatus == DaneAssociationMatchStatus.Match);

        /// <summary>Fully qualified TLSA owner names that were queried (e.g., _443._tcp.example.com).</summary>
        public List<string> QueriedNames { get; private set; } = new List<string>();

        private readonly List<string> _selectedServiceOwners = new List<string>();
        private readonly List<string> _secureTlsaOwners = new List<string>();
        internal IReadOnlyList<string> SelectedServiceOwners => _selectedServiceOwners;
        internal void SelectServiceOwner(string owner, bool secureTlsaRecords) {
            if (!_selectedServiceOwners.Contains(owner, StringComparer.OrdinalIgnoreCase)) {
                _selectedServiceOwners.Add(owner);
            }
            if (secureTlsaRecords && !_secureTlsaOwners.Contains(owner, StringComparer.OrdinalIgnoreCase)) {
                _secureTlsaOwners.Add(owner);
            }
        }

        /// <summary>Whether service discovery found a locally DNSSEC-validated TLSA RRset.</summary>
        public bool HasSecureTlsaRecords => _secureTlsaOwners.Count > 0;

        /// <summary>Whether MX records used for SMTP service selection were locally DNSSEC validated. Null when MX selection was not used.</summary>
        public bool? MxDnssecValidated { get; internal set; }

        private readonly List<string> _failedDnsQueries = new List<string>();
        /// <summary>True when service discovery could not establish TLSA presence or absence for every query.</summary>
        public bool DnsQueryFailed => _failedDnsQueries.Count > 0;
        /// <summary>DNS names whose service discovery queries failed.</summary>
        public IReadOnlyList<string> FailedDnsQueries => _failedDnsQueries;

        internal void RecordDnsQueryFailure(string name, string detail, InternalLogger logger) {
            if (_failedDnsQueries.Contains(name, StringComparer.OrdinalIgnoreCase)) return;
            _failedDnsQueries.Add(name);
            logger.WriteWarningCode(DaneCodes.QueryFailed, "DANE DNS query failed for {0}: {1}", name, detail);
        }

        /// <summary>Ports that were probed for TLSA lookups.</summary>
        public List<int> QueriedPorts { get; private set; } = new List<int>();

        /// <summary>Service types that were probed.</summary>
        public List<ServiceType> QueriedServiceTypes { get; private set; } = new List<ServiceType>();

        /// <summary>Relevant standards for DANE analysis.</summary>
        public IReadOnlyList<StandardReference> RfcReferences => new[] {
            new StandardReference { Title = "DANE TLSA", Reference = "RFC 6698", Url = "https://datatracker.ietf.org/doc/html/rfc6698" }
        };

        /// <summary>Structured assessments captured during DANE analysis.</summary>
        public List<Assessment> Assessments { get; } = new();
        /// <summary>Represents the recommendations value.</summary>
        public IReadOnlyList<RecommendationAdvice> Recommendations => RecommendationEngine.From(Assessments);


        /// <summary>Executes the reset operation.</summary>
        public void Reset() {
            ResetResults();
            _failedDnsQueries.Clear();
            _selectedServiceOwners.Clear();
            _secureTlsaOwners.Clear();
            MxDnssecValidated = null;
            QueriedNames = new List<string>();
            QueriedPorts = new List<int>();
            QueriedServiceTypes = new List<ServiceType>();
        }

        private void ResetResults() {
            AnalysisResults = new List<DANERecordAnalysis>();
            NumberOfRecords = 0;
            HasDuplicateRecords = false;
            HasInvalidRecords = false;
        }


        /// <summary>Analyzes dane records.</summary>
        public Task AnalyzeDANERecords(IEnumerable<DnsAnswer> dnsResults, InternalLogger logger, CancellationToken cancellationToken = default) {
            AssessmentCollector.StartRun(this, cancellationToken);
            using var _collector = AssessmentCollector.ForAnalysis(logger, this, category: "DANE");
            ResetResults();

            cancellationToken.ThrowIfCancellationRequested();

            if (dnsResults == null) {
                logger.WriteVerbose("DNS query returned no results.");
                return Task.CompletedTask;
            }

            var daneRecordList = dnsResults.ToList();

            // Group by the correct data property for duplicate detection
            var duplicateRecords = daneRecordList.GroupBy(x => x.Data).Where(g => g.Count() > 1).ToList();
            if (duplicateRecords.Any()) {
                HasDuplicateRecords = true;
            }

            NumberOfRecords = daneRecordList.Count;

            foreach (var record in daneRecordList) {
                cancellationToken.ThrowIfCancellationRequested();
                using var _scope = _collector.PushTarget(record.Name);
                var analysis = new DANERecordAnalysis();
                analysis.DomainName = record.Name;
                analysis.DANERecord = record.Data;

                if (!string.IsNullOrEmpty(record.Name)) {
                    var match = System.Text.RegularExpressions.Regex.Match(record.Name, @"^_(\d+)\._(tcp|udp)\.");
                    if (match.Success && int.TryParse(match.Groups[1].Value, out var port)) {
                        analysis.ServiceType = (ServiceType)port;
                    }
                }
                logger.WriteVerbose($"Analyzing DANE record {record.Data}");

                // Split the DANE record into its four components as defined in
                // RFC 6698 section 2: certificate usage, selector, matching
                // type and certificate association data.
                var components = record.Data.Split(new[] { ' ' }, StringSplitOptions.RemoveEmptyEntries);
                // The hexadecimal data may be written in several groups (RFC 6698 section 2.2).
                if (components.Length > 4 && components.Skip(3).All(IsHexadecimal)) {
                    components = components.Take(3).Concat(new[] { string.Concat(components.Skip(3)) }).ToArray();
                }

                analysis.NumberOfFields = components.Length;
                // A TLSA record must contain exactly four fields as per RFC 6698
                // (usage, selector, matching type and certificate data).
                analysis.CorrectNumberOfFields = components.Length == 4;

                if (!analysis.CorrectNumberOfFields) {
                    AnalysisResults.Add(analysis);
                    continue;
                }

                var usagePart = components[0];
                var selectorPart = components[1];
                var matchingPart = components[2];
                var associationData = components[3].Trim();

                bool usageParsed = int.TryParse(usagePart, out int usageValue);
                bool selectorParsed = int.TryParse(selectorPart, out int selectorValue);
                bool matchingParsed = int.TryParse(matchingPart, out int matchingTypeValue);

                analysis.ValidUsage = usageParsed && ValidateUsage(usageValue);
                analysis.ValidSelector = selectorParsed && ValidateSelector(selectorValue);
                analysis.ValidCertificateAssociationData = IsHexadecimal(associationData);

                if (!usageParsed) {
                    logger.WriteWarningCode(DaneCodes.UsageNotNumeric, $"TLSA usage field '{usagePart}' is not numeric");
                } else if (!ValidateUsage(usageValue)) {
                    logger.WriteWarningCode(DaneCodes.UsageInvalid, $"TLSA usage '{usageValue}' is invalid, expected 0-3");
                }

                if (!selectorParsed) {
                    logger.WriteWarningCode(DaneCodes.SelectorNotNumeric, $"TLSA selector field '{selectorPart}' is not numeric");
                } else if (!ValidateSelector(selectorValue)) {
                    logger.WriteWarningCode(DaneCodes.SelectorInvalid, $"TLSA selector value '{selectorValue}' is invalid, expected 0 or 1");
                }

                if (!matchingParsed) {
                    logger.WriteWarningCode(DaneCodes.MatchingTypeNotNumeric, $"TLSA matching type field '{matchingPart}' is not numeric");
                }

                if (!usageParsed || !selectorParsed || !matchingParsed) {
                    analysis.ValidMatchingType = false;
                    AnalysisResults.Add(analysis);
                    continue;
                }

                // Matching type defines how certificate association data is
                // interpreted.  For digest-based types we verify the expected
                // length of the hexadecimal string (SHA-256 => 64 hex chars,
                // SHA-512 => 128 hex chars).  For type 0 the data is the full
                // certificate and length is implementation specific.
                int expectedLength = matchingTypeValue switch {
                    1 => 64,
                    2 => 128,
                    _ => 0
                };

                analysis.CorrectLengthOfCertificateAssociationData = matchingTypeValue == 0 || associationData.Length == expectedLength;
                analysis.LengthOfCertificateAssociationData = associationData.Length;
                analysis.ValidMatchingType = ValidateMatchingType(matchingTypeValue);
                if (!analysis.ValidMatchingType) {
                    logger.WriteWarningCode(DaneCodes.MatchingTypeInvalid, $"TLSA matching type '{matchingTypeValue}' is invalid, expected 0, 1 or 2");
                }


                analysis.CertificateUsage = TranslateUsage(usageValue);
                analysis.SelectorField = TranslateSelector(selectorValue);
                analysis.MatchingTypeField = TranslateMatchingType(matchingTypeValue);
                analysis.CertificateAssociationData = associationData; // This is typically a hex string, so no translation is needed

                // RFC 6698 does not restrict selector or matching type based on
                // certificate usage, so all combinations are considered valid.

                // RFC 7672 section 3.1 recommends 3 1 1, which pins the key of the server, and 2 0 1, the certificate of its
                // issuer. 2 1 1 pins the key of the issuer and stays valid when the issuer's certificate is renewed.
                bool recommended = matchingTypeValue == 1 && (usageValue == 3 && selectorValue == 1 || usageValue == 2 && selectorValue is 0 or 1);
                analysis.IsValidChoiceForSmtp = analysis.ServiceType == ServiceType.SMTP && recommended;
                if (analysis.ServiceType == ServiceType.SMTP && !analysis.IsValidChoiceForSmtp) {
                    logger.WriteWarningCode(DaneCodes.ComboNotRecommended, $"TLSA {usageValue} {selectorValue} {matchingTypeValue} is not recommended for SMTP; use 3 1 1, 2 0 1 or 2 1 1");
                }

                analysis.IsValidChoiceForHttps = analysis.ServiceType == ServiceType.HTTPS && recommended;
                if (analysis.ServiceType == ServiceType.HTTPS && !analysis.IsValidChoiceForHttps) {
                    logger.WriteWarningCode(DaneCodes.ComboNotRecommended, $"TLSA {usageValue} {selectorValue} {matchingTypeValue} is not recommended for HTTPS; use 3 1 1, 2 0 1 or 2 1 1");
                }

                analysis.ValidDANERecord = analysis.ValidUsage && analysis.ValidSelector && analysis.ValidMatchingType && analysis.CorrectNumberOfFields && analysis.CorrectLengthOfCertificateAssociationData && analysis.ValidCertificateAssociationData;
                if (analysis.ValidDANERecord)
                {
                    logger.WriteInformationCode(DaneCodes.RecordValid, $"TLSA record syntax valid for {record.Name}");
                }

                // Add the analysis to the results
                AnalysisResults.Add(analysis);
            }

            cancellationToken.ThrowIfCancellationRequested();
            HasInvalidRecords = AnalysisResults.Any(x => !x.ValidDANERecord);
            return Task.CompletedTask;
        }

        private bool ValidateUsage(int usageValue) {
            return usageValue switch {
                0 or 1 or 2 or 3 => true,
                _ => false,
            };
        }
        private bool ValidateSelector(int selectorValue) {
            return selectorValue switch {
                0 or 1 => true,
                _ => false,
            };
        }
        private bool ValidateMatchingType(int matchingValue) {
            return matchingValue switch {
                0 or 1 or 2 => true,
                _ => false,
            };
        }

        private TlsaUsage TranslateUsage(int usage) {
            return usage switch {
                0 => TlsaUsage.PkixTa,
                1 => TlsaUsage.PkixEe,
                2 => TlsaUsage.DaneTa,
                3 => TlsaUsage.DaneEe,
                _ => TlsaUsage.Unknown,
            };
        }

        private TlsaSelector TranslateSelector(int selector) {
            return selector switch {
                0 => TlsaSelector.Cert,
                1 => TlsaSelector.Spki,
                _ => TlsaSelector.Unknown,
            };
        }

        private TlsaMatchingType TranslateMatchingType(int matchingType) {
            return matchingType switch {
                0 => TlsaMatchingType.Full,
                1 => TlsaMatchingType.Sha256,
                2 => TlsaMatchingType.Sha512,
                _ => TlsaMatchingType.Unknown,
            };
        }

        private bool IsHexadecimal(string input) {
            return input.Length > 0 && input.Length % 2 == 0 && input.All(character =>
                (character >= '0' && character <= '9') ||
                (character >= 'a' && character <= 'f') ||
                (character >= 'A' && character <= 'F'));
        }
    }

    /// <summary>
    /// Detailed analysis information for a single DANE record.
    /// </summary>
    /// <para>Part of the DomainDetective project.</para>
    public class DANERecordAnalysis {
        /// <summary>Gets or sets the domain name that provided the record.</summary>
        public string DomainName { get; set; } = string.Empty;

        /// <summary>Gets or sets the associated service type.</summary>
        public ServiceType ServiceType { get; set; } = ServiceType.HTTPS;

        /// <summary>Gets or sets the raw TLSA record.</summary>
        public string DANERecord { get; set; } = string.Empty;
        /// <summary>Gets or sets a value indicating whether the record passed all validations.</summary>
        public bool ValidDANERecord { get; set; }
        /// <summary>Gets the result of comparing this TLSA record with live certificate evidence.</summary>
        public DaneAssociationMatchStatus AssociationMatchStatus { get; set; }
        /// <summary>Gets a value indicating whether live certificate evidence matched the association data.</summary>
        public bool CertificateMatches => AssociationMatchStatus == DaneAssociationMatchStatus.Match;
        /// <summary>Authentication result, separate from matching association bytes.</summary>
        public DaneAuthenticationStatus AuthenticationStatus { get; internal set; }
        /// <summary>Reason for the current authentication result.</summary>
        public string? AuthenticationExplanation { get; internal set; }
        /// <summary>Gets or sets whether the usage field is valid.</summary>
        public bool ValidUsage { get; set; }
        /// <summary>Gets or sets whether the selector field is valid.</summary>
        public bool ValidSelector { get; set; }
        /// <summary>Gets or sets whether the matching type is valid.</summary>
        public bool ValidMatchingType { get; set; }
        /// <summary>Gets or sets whether the certificate association data is valid hexadecimal.</summary>
        public bool ValidCertificateAssociationData { get; set; }
        /// <summary>Gets or sets a value indicating whether this configuration is recommended for SMTP.</summary>
        public bool IsValidChoiceForSmtp { get; set; }
        /// <summary>Gets or sets a value indicating whether this configuration is recommended for HTTPS.</summary>
        public bool IsValidChoiceForHttps { get; set; }
        /// <summary>Gets or sets the certificate usage value.</summary>
        public TlsaUsage CertificateUsage { get; set; }
        /// <summary>Gets or sets the selector value.</summary>
        public TlsaSelector SelectorField { get; set; }
        /// <summary>Gets or sets the matching type value.</summary>
        public TlsaMatchingType MatchingTypeField { get; set; }
        /// <summary>Gets or sets the certificate association data.</summary>
        public string CertificateAssociationData { get; set; } = string.Empty;
        /// <summary>Gets or sets a value indicating whether the record contains four fields.</summary>
        public bool CorrectNumberOfFields { get; set; }
        /// <summary>Gets or sets whether the certificate association data has the expected length.</summary>
        public bool CorrectLengthOfCertificateAssociationData { get; set; }
        /// <summary>Gets or sets the length of the association data.</summary>
        public int LengthOfCertificateAssociationData { get; set; }
        /// <summary>Gets or sets the total number of fields in the record.</summary>
        public int NumberOfFields { get; set; }
    }

    /// <summary>Describes the result of validating TLSA association data against live certificate evidence.</summary>
    public enum DaneAssociationMatchStatus {
        /// <summary>No certificate comparison was attempted.</summary>
        NotChecked = 0,
        /// <summary>The selected certificate material matched the TLSA association data.</summary>
        Match = 1,
        /// <summary>Certificate evidence was available but did not match.</summary>
        NoMatch = 2,
        /// <summary>The comparison could not be trusted or completed.</summary>
        CheckFailed = 3
    }
}
