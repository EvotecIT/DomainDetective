using DnsClientX;
using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Text;
using System.Threading.Tasks;

namespace DomainDetective {

    /// <summary>
    /// Performs analysis of CAA DNS records for a domain.
    /// </summary>
    /// <para>Part of the DomainDetective project.</para>
    /// <remarks>
    /// The analysis inspects CAA tags to determine which certificate
    /// authorities are permitted to issue certificates for the domain.
    /// </remarks>
    public partial class CAAAnalysis : IHasAssessments {
        /// <summary>Gets or sets the subject value.</summary>
        public string? Subject { get; set; }
        /// <summary>Gets or sets the domain name that provided the record.</summary>
        public string? DomainName { get; set; }
        /// <summary>Gets a value indicating whether the applicable CAA RRset was inherited from a parent name.</summary>
        public bool PolicyInherited => !string.IsNullOrWhiteSpace(Subject) && !string.IsNullOrWhiteSpace(DomainName) &&
                                       !string.Equals(Subject, DomainName, StringComparison.OrdinalIgnoreCase);

        /// <summary>
        /// Gets a short explanation of CAA record purpose.
        /// </summary>
        public string Description { get; set; } =
            @"A Certification Authority Authorization (CAA) record allows a domain to specify which certificate authorities (CAs)
are permitted to issue certificates for it.

By using CAA records, domain owners have the ability to state which certificate authorities can issue a certificate for their domain.
These records also offer a way to set notification rules in case a certificate is requested from a certificate authority that is not authorized.

In the absence of a CAA record, any CA has the permission to issue a certificate for the domain.
However, if a CAA record exists, only the CAs listed in that record(s) have the authorization to issue certificates for the hostname.

CAA records can establish policy for the entire domain or for specific hostnames, and these policies are inherited by subdomains.
As an illustration, a CAA record that is set on example.com is also applicable to subdomain.example.com.";
        /// <summary>Gets the number of syntactically valid records.</summary>
        public int ValidRecords { get; private set; }
        /// <summary>Gets the number of syntactically invalid records.</summary>
        public int InvalidRecords { get; private set; }
        /// <summary>Gets issuers allowed to issue certificates for the domain.</summary>
        public List<string> CanIssueCertificatesForDomain { get; set; } = new List<string>();
        /// <summary>Gets issuers allowed to issue wildcard certificates.</summary>
        public List<string> CanIssueWildcardCertificatesForDomain { get; set; } = new List<string>();

        /// <summary>Gets issuers authorised to issue S/MIME certificates.</summary>
        public List<string> CanIssueMail { get; set; } = new List<string>();

        /// <summary>Gets email addresses for CAA violation reports.</summary>
        public List<string> ReportViolationEmail { get; set; } = new List<string>();

        /// <summary>Gets or sets a value indicating whether conflicting directives were detected.</summary>
        public bool Conflicting { get; set; }

        /// <summary>Gets a value indicating whether duplicate issuers were found.</summary>
        public bool HasDuplicateIssuers { get; private set; }

        /// <summary>Gets or sets a value indicating conflicting mail issuance rules.</summary>
        public bool ConflictingMailIssuance { get; set; }
        /// <summary>Gets or sets a value indicating conflicting certificate issuance rules.</summary>
        public bool ConflictingCertificateIssuance { get; set; }
        /// <summary>Gets or sets a value indicating conflicting wildcard certificate issuance rules.</summary>
        public bool ConflictingWildcardCertificateIssuance { get; set; }

        /// <summary>Gets a value indicating whether the overall CAA configuration appears valid.</summary>
        public bool Valid {
            get {
                if (!Conflicting && InvalidRecords == 0) {
                    return true;
                } else {
                    return false;
                }
            }
        }

        /// <summary>Gets the per-record analysis results.</summary>
        public List<CAARecordAnalysis> AnalysisResults { get; private set; } = new List<CAARecordAnalysis>();

        /// <summary>Gets the assessments value.</summary>
        public List<Assessment> Assessments { get; } = new();
        /// <summary>Represents the recommendations value.</summary>
        public IReadOnlyList<RecommendationAdvice> Recommendations => RecommendationEngine.From(Assessments);

        /// <summary>
        /// Parses the supplied CAA records and populates analysis properties.
        /// </summary>
        /// <param name="dnsResults">DNS query results containing CAA records.</param>
        /// <param name="logger">Logger used for warnings and errors.</param>
        public Task AnalyzeCAARecords(IEnumerable<DnsAnswer> dnsResults, InternalLogger logger) {
            AssessmentCollector.StartRun(this);
            using var _collector = AssessmentCollector.ForAnalysis(logger, this, category: "CAA", target: Subject ?? DomainName);
            // reset all properties so repeated calls don't accumulate data
            DomainName = null;
            ValidRecords = 0;
            InvalidRecords = 0;
            CanIssueCertificatesForDomain = new List<string>();
            CanIssueWildcardCertificatesForDomain = new List<string>();
            CanIssueMail = new List<string>();
            CanIssueVmc = new List<string>();
            VmcIssuanceDenied = false;
            PersistentValidations = Array.Empty<PersistentValidationRecord>();
            PersistentValidationsRead = false;
            ReportViolationEmail = new List<string>();
            Conflicting = false;
            ConflictingMailIssuance = false;
            ConflictingCertificateIssuance = false;
            ConflictingWildcardCertificateIssuance = false;
            HasDuplicateIssuers = false;
            AnalysisResults = new List<CAARecordAnalysis>();

            if (dnsResults == null) {
                logger.WriteVerbose("DNS query returned no results.");
                return Task.CompletedTask;
            }

            var caaRecordList = dnsResults.ToList();

            if (!caaRecordList.Any()) {
                logger.WriteVerbose("No CAA record found.");
                return Task.CompletedTask;
            }

            DomainName = caaRecordList.First().Name;
            using var _t = _collector.PushTarget(DomainName);

            foreach (var record in caaRecordList) {
                var analysis = new CAARecordAnalysis();
                var caaRecord = record.Data;

                logger.WriteVerbose($"Analyzing CAA record {caaRecord}");

                analysis.CAARecord = caaRecord;

                var properties = caaRecord.Split(new[] { ' ' }, 3); // Split into 3 parts at most
                    // RFC 8659 section 4.1 specifies that the flag field must be a
                // single unsigned octet in the range 0-255.  We validate the
                // numeric value before processing the remaining parts.
                if (properties.Length == 3 && int.TryParse(properties[0].Trim(), NumberStyles.None, CultureInfo.InvariantCulture, out var flag)) {
                    var tag = properties[1].Trim();
                    var value = properties[2];

                    // Validate flag
                    analysis.Flag = flag.ToString();
                    if (flag < 0 || flag > 255) {
                        analysis.InvalidFlag = true;
                    } else if ((flag & 0x7F) != 0) {
                        // RFC 8659 section 4.1: a CA ignores reserved bits, so the record still authorizes its issuer.
                        logger.WriteWarningCode(CaaCodes.ReservedFlagBits, $"CAA record uses reserved flag bits: {flag}");
                    }
                    analysis.Critical = (flag & 0x80) == 0x80;

                    // Validate tag and set the Tag property
                    var validTags = new Dictionary<string, CAATagType>(StringComparer.OrdinalIgnoreCase) {
                            { "issue", CAATagType.Issue },
                            { "issuewild", CAATagType.IssueWildcard },
                            { "iodef", CAATagType.Iodef },
                            { "issuemail", CAATagType.IssueMail },
                            { "issuevmc", CAATagType.IssueVmc }
                        };
                    if (validTags.TryGetValue(tag, out var tagType)) {
                        analysis.Tag = tagType;
                    } else {
                        analysis.Tag = CAATagType.Unknown;
                        if (analysis.Critical) {
                            analysis.InvalidTag = true;
                            logger.WriteWarningCode(CaaCodes.UnknownCriticalTag, $"Unknown CAA property tag '{tag}' flagged as critical");
                        }
                    }

                    // Validate value
                    // Validate value
                    bool isValueQuoted = value.Length >= 2 && value[0] == '"' && value[value.Length - 1] == '"';
                    if (isValueQuoted || !value.Contains(" ")) {
                        if (isValueQuoted) {
                            // Remove the wrapping double quotes
                            value = value.Substring(1, value.Length - 2);

                            // Check for unescaped inner double quotes
                            if (value.Contains("\"")) {
                                analysis.InvalidValueUnescapedQuotes = true;
                                //  continue;
                            }

                            // Replace escaped double quotes with actual double quotes
                            value = value.Replace("\\\"", "\"");
                        }

                        // Existing code for additional validation...
                        analysis.Value = value; // Move this line outside the if block
                    } else {
                        analysis.InvalidValueUnescapedQuotes = true;
                        //continue;
                    }

                    // Additional validation for the tags that name an issuer
                    if (tagType == CAATagType.Issue || tagType == CAATagType.IssueWildcard || tagType == CAATagType.IssueMail || tagType == CAATagType.IssueVmc) {
                        var parts = value.Split(new[] { ';' }, 2); // Split into issuer and parameters
                        var domainName = parts[0].Trim();
                        if (!string.IsNullOrEmpty(domainName) && !IsValidIssuerDomainName(domainName)) {
                            analysis.InvalidValueWrongDomain = true;
                        }

                        analysis.Issuer = string.IsNullOrWhiteSpace(domainName) ? null : domainName;

                        // Parse additional parameters. Parameters on an empty issuer do not
                        // authorize issuance, but remain syntactically inspectable.
                        var parameters = new Dictionary<string, string>();
                        bool repeatedAccount = false;
                        if (parts.Length > 1) {
                            var paramParts = parts[1].Split(new[] { ';' }, StringSplitOptions.RemoveEmptyEntries);
                            for (int i = 0; i < paramParts.Length; i++) {
                                var trimmedPart = paramParts[i].Trim();
                                if (trimmedPart.Length == 0) {
                                    continue;
                                }
                                var keyValue = trimmedPart.Split(new[] { '=' }, 2);
                                if (keyValue.Length == 2 && keyValue[0].Trim().Length > 0) {
                                    repeatedAccount |= keyValue[0].Trim().Equals("accounturi", StringComparison.OrdinalIgnoreCase)
                                        && FindParameter(parameters, "accounturi") != null;
                                    parameters[keyValue[0].Trim()] = keyValue[1].Trim();
                                } else {
                                    analysis.InvalidValueWrongParameters = true;
                                }
                            }
                        }
                        analysis.Parameters = parameters;
                        if (analysis.Issuer != null && (tagType == CAATagType.Issue || tagType == CAATagType.IssueWildcard)) {
                            CheckIssuanceParameters(analysis.Issuer, parameters, repeatedAccount, logger);
                        }
                    }
                    analysis.Value = value;
                } else {
                    analysis.InvalidFlag = true;
                    analysis.InvalidTag = true;
                    analysis.InvalidValueUnescapedQuotes = true;
                }

                if (analysis.InvalidFlag || analysis.InvalidTag || analysis.InvalidValueUnescapedQuotes || analysis.InvalidValueWrongDomain || analysis.InvalidValueWrongParameters) {
                    InvalidRecords++;
                    analysis.Invalid = true;
                } else {
                    ValidRecords++;
                    analysis.Invalid = false;
                }

                if (analysis.Tag == CAATagType.IssueMail) {
                    if (analysis.Issuer == null) {
                        analysis.DenyMailCertificateIssuance = true;
                    } else {
                        analysis.AllowMailCertificateIssuance = true;
                    }
                } else if (analysis.Tag == CAATagType.Issue) {
                    if (analysis.Issuer == null) {
                        analysis.DenyCertificateIssuance = true;
                    } else {
                        analysis.AllowCertificateIssuance = true;
                    }
                } else if (analysis.Tag == CAATagType.IssueWildcard) {
                    if (analysis.Issuer == null) {
                        analysis.DenyWildcardCertificateIssuance = true;
                    } else {
                        analysis.AllowWildcardCertificateIssuance = true;
                    }
                } else if (analysis.Tag == CAATagType.Iodef) {
                    analysis.IsContactRecord = true;
                    if (!analysis.Invalid && !IsReportUrl(analysis.Value)) {
                        logger.WriteWarningCode(CaaCodes.IodefInvalid, "CAA iodef value '{0}' is not a mailto:, https: or http: URL, so no certificate authority can report to it.", analysis.Value);
                    }
                }

                AnalysisResults.Add(analysis);
            }

            CheckForConflicts();
            GenerateLists(logger);
            return Task.CompletedTask;
        }
        /// <summary>
        /// Builds summary lists of issuers and contact addresses from <see cref="AnalysisResults"/>.
        /// </summary>
        /// <param name="logger">Logger used for duplicate warnings.</param>
        public void GenerateLists(InternalLogger logger) {
            var certificateIssuers = AnalysisResults
                .Where(a => !a.InvalidFlag && !a.InvalidTag && !a.InvalidValueUnescapedQuotes && !a.InvalidValueWrongDomain && !a.InvalidValueWrongParameters && a.Tag == CAATagType.Issue && a.Value != ";")
                .Select(a => a.Issuer)
                .Where(i => !string.IsNullOrWhiteSpace(i))
                .Select(i => i!)
                .ToList();

            var wildcardIssuers = AnalysisResults
                .Where(a => !a.InvalidFlag && !a.InvalidTag && !a.InvalidValueUnescapedQuotes && !a.InvalidValueWrongDomain && !a.InvalidValueWrongParameters && a.Tag == CAATagType.IssueWildcard && a.Value != ";")
                .Select(a => a.Issuer)
                .Where(i => !string.IsNullOrWhiteSpace(i))
                .Select(i => i!)
                .ToList();

            var mailIssuers = AnalysisResults
                .Where(a => !a.InvalidFlag && !a.InvalidTag && !a.InvalidValueUnescapedQuotes && !a.InvalidValueWrongDomain && !a.InvalidValueWrongParameters && a.Tag == CAATagType.IssueMail && a.Value != ";")
                .Select(a => a.Value)
                .ToList();

            var emails = AnalysisResults
                .Where(a => a.IsContactRecord && IsReportUrl(a.Value))
                .Select(a => a.Value)
                .ToList();

            HasDuplicateIssuers =
                certificateIssuers.Count != certificateIssuers.Distinct(StringComparer.OrdinalIgnoreCase).Count() ||
                wildcardIssuers.Count != wildcardIssuers.Distinct(StringComparer.OrdinalIgnoreCase).Count() ||
                mailIssuers.Count != mailIssuers.Distinct(StringComparer.OrdinalIgnoreCase).Count();

            if (HasDuplicateIssuers) {
                logger.WriteWarningCode(CaaCodes.DuplicateIssuers, $"Duplicate CAA issuers detected for {DomainName}");
            }

            CanIssueCertificatesForDomain = certificateIssuers.Distinct(StringComparer.OrdinalIgnoreCase).ToList();
            var hasIssueWildProperty = AnalysisResults.Any(a => !a.Invalid && a.Tag == CAATagType.IssueWildcard);
            CanIssueWildcardCertificatesForDomain = (hasIssueWildProperty ? wildcardIssuers : certificateIssuers)
                .Distinct(StringComparer.OrdinalIgnoreCase)
                .ToList();
            CanIssueMail = mailIssuers.Distinct(StringComparer.OrdinalIgnoreCase).ToList();
            var vmcRecords = AnalysisResults.Where(static a => !a.Invalid && a.Tag == CAATagType.IssueVmc).ToList();
            CanIssueVmc = vmcRecords.Where(static a => a.Issuer != null).Select(static a => a.Issuer!).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
            VmcIssuanceDenied = vmcRecords.Count > 0 && CanIssueVmc.Count == 0;
            ReportViolationEmail = emails.Distinct(StringComparer.OrdinalIgnoreCase).ToList();

            if (Valid && AnalysisResults.Count > 0) {
                logger.WriteInformationCode(CaaCodes.RecordPresent, $"CAA record present with {AnalysisResults.Count} record(s)");
            }

            if (ReportViolationEmail.Count > 0) {
                logger.WriteInformationCode(CaaCodes.IodefPresent, $"CAA reporting endpoint(s) configured: {ReportViolationEmail.Count}");
            }
        }

        /// <summary>
        /// Sets conflict flags based on <see cref="AnalysisResults"/> content.
        /// </summary>
        public void CheckForConflicts() {
            // CAA issuer authorizations are additive. An empty issuer value only
            // denies issuance when no non-empty issuer is authorized for that property.
            Conflicting = false;
            ConflictingCertificateIssuance = false;
            ConflictingWildcardCertificateIssuance = false;
            ConflictingMailIssuance = false;
        }

        private static bool IsValidIssuerDomainName(string value) {
            try {
                var ascii = new IdnMapping().GetAscii(value.TrimEnd('.'));
                if (ascii.Length == 0 || ascii.Length > 253) {
                    return false;
                }
                foreach (var label in ascii.Split('.')) {
                    if (label.Length == 0 || label.Length > 63 || label[0] == '-' || label[label.Length - 1] == '-') {
                        return false;
                    }
                    if (label.Any(character => !char.IsLetterOrDigit(character) && character != '-')) {
                        return false;
                    }
                }
                return true;
            } catch (ArgumentException) {
                return false;
            }
        }


    }

    /// <summary>
    /// Detailed breakdown of a single CAA DNS record.
    /// </summary>
    /// <para>Part of the DomainDetective project.</para>
    public class CAARecordAnalysis {
        /// <summary>Gets or sets the raw CAA record text.</summary>
        public string CAARecord { get; set; } = string.Empty;
        /// <summary>Gets or sets the flag field.</summary>
        public string Flag { get; set; } = string.Empty;
        /// <summary>Gets or sets a value indicating whether the critical bit is set.</summary>
        public bool Critical { get; set; }
        /// <summary>Gets or sets the parsed tag type.</summary>
        public CAATagType Tag { get; set; }
        /// <summary>Gets or sets the record value.</summary>
        public string Value { get; set; } = string.Empty;
        /// <summary>Gets or sets the issuer domain name.</summary>
        public string? Issuer { get; set; }
        /// <summary>Gets or sets a value indicating whether the record failed validation.</summary>
        public bool Invalid { get; set; }
        /// <summary>Gets or sets a value indicating an invalid flag field.</summary>
        public bool InvalidFlag { get; set; }
        /// <summary>Gets or sets a value indicating an unrecognised tag.</summary>
        public bool InvalidTag { get; set; }
        /// <summary>Gets or sets a value indicating unescaped quotes in the value field.</summary>
        public bool InvalidValueUnescapedQuotes { get; set; }
        /// <summary>Gets or sets a value indicating that the value contained an invalid domain.</summary>
        public bool InvalidValueWrongDomain { get; set; }
        /// <summary>Gets or sets a value indicating malformed additional parameters.</summary>
        public bool InvalidValueWrongParameters { get; set; }
        /// <summary>Gets or sets a value indicating that certificate issuance is denied.</summary>
        public bool DenyCertificateIssuance { get; set; }
        /// <summary>Gets or sets a value indicating that wildcard certificate issuance is denied.</summary>
        public bool DenyWildcardCertificateIssuance { get; set; }
        /// <summary>Gets or sets a value indicating that S/MIME certificate issuance is denied.</summary>
        public bool DenyMailCertificateIssuance { get; set; }
        /// <summary>Gets or sets a value indicating that certificate issuance is allowed.</summary>
        public bool AllowCertificateIssuance { get; set; }
        /// <summary>Gets or sets a value indicating that wildcard certificate issuance is allowed.</summary>
        public bool AllowWildcardCertificateIssuance { get; set; }
        /// <summary>Gets or sets a value indicating that S/MIME certificate issuance is allowed.</summary>
        public bool AllowMailCertificateIssuance { get; set; }
        /// <summary>Gets or sets a value indicating that the record is a contact record.</summary>
        public bool IsContactRecord { get; set; }
        /// <summary>Gets or sets additional key/value parameters.</summary>
        public Dictionary<string, string> Parameters { get; set; } = new Dictionary<string, string>();
    }

}
