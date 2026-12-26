using DnsClientX;
using System;
using System.Collections.Generic;
using System.Linq;
using System.Net.Http;
using System.Net.Mail;
using System.Threading;
using System.Threading.Tasks;
using DomainDetective.Helpers;

namespace DomainDetective {
    /// <summary>
    /// Analyzes SMTP TLS Reporting (TLSRPT) policies according to RFC 8460.
    /// </summary>
    /// <para>Part of the DomainDetective project.</para>
public class TLSRPTAnalysis : IHasAssessments {
        /// <summary>Domain under analysis.</summary>
        public string? Subject { get; set; }
        /// <summary>DNS TTL (seconds) of the TLSRPT TXT record as returned by DNS.</summary>
        public int? DnsRecordTtl { get; private set; }
        /// <summary>TTL (seconds) of the CNAME record when this record was resolved via CNAME alias.</summary>
        public int? CnameTtl { get; private set; }
        /// <summary>True when the TLSRPT record was resolved through a CNAME alias.</summary>
        public bool IsCnameResolved { get; private set; }
        /// <summary>The concatenated TLSRPT record.</summary>
        public string? TlsRptRecord { get; private set; }

        /// <summary>Indicates whether a TLSRPT record exists.</summary>
        public bool TlsRptRecordExists { get; private set; }

        /// <summary>Indicates whether multiple records were found.</summary>
        public bool MultipleRecords { get; private set; }

        /// <summary>Indicates whether the record starts with v=TLSRPTv1.</summary>
        public bool StartsCorrectly { get; private set; }

        /// <summary>True when at least one RUA destination is defined.</summary>
        public bool RuaDefined { get; private set; }
        /// <summary>Gets or sets the mailto rua value.</summary>
        public List<string> MailtoRua { get; private set; } = new();
        /// <summary>Gets or sets the http rua value.</summary>
        public List<string> HttpRua { get; private set; } = new();
        /// <summary>Gets or sets the invalid rua value.</summary>
        public List<string> InvalidRua { get; private set; } = new();
        /// <summary>Gets or sets the unknown tags value.</summary>
        public List<string> UnknownTags { get; private set; } = new();

        /// <summary>Represents the policy valid value.</summary>
        public bool PolicyValid => TlsRptRecordExists && !MultipleRecords && StartsCorrectly && RuaDefined &&
                                   InvalidRua.Count == 0 && MailtoRua.Count + HttpRua.Count > 0;

        /// <summary>Optional: when true, attempts a lightweight HEAD to HTTPS RUA endpoints to verify reachability.</summary>
        public bool CheckEndpoints { get; set; }
        /// <summary>HTTP status per HTTPS RUA endpoint (when CheckEndpoints = true).</summary>
        public Dictionary<string, int> RuaHttpStatus { get; private set; } = new();

        /// <summary>HTTP client used for HTTPS RUA validation. Override for testing.</summary>
        public HttpClient HttpClient { get; set; } = HttpClientPlatformFactory.CreateRedirectClient(maxAutomaticRedirections: 5);

        /// <summary>Relevant standards for TLSRPT analysis.</summary>
        public IReadOnlyList<StandardReference> RfcReferences => new[] {
            new StandardReference { Title = "SMTP TLS Reporting", Reference = "RFC 8460", Url = "https://datatracker.ietf.org/doc/html/rfc8460" }
        };

        /// <summary>Structured assessments captured during TLSRPT analysis.</summary>
        public List<Assessment> Assessments { get; } = new();
        /// <summary>Represents the recommendations value.</summary>
        public IReadOnlyList<RecommendationAdvice> Recommendations => RecommendationEngine.From(Assessments);

        /// <summary>Analyzes tls rpt records.</summary>
        public async Task AnalyzeTlsRptRecords(IEnumerable<DnsAnswer> dnsResults, InternalLogger logger, CancellationToken cancellationToken = default) {
            AssessmentCollector.StartRun(this, cancellationToken);
            using var _collector = AssessmentCollector.ForAnalysis(logger, this, category: "TLSRPT", target: Subject);
            cancellationToken.ThrowIfCancellationRequested();

            TlsRptRecord = null;
            TlsRptRecordExists = false;
            MultipleRecords = false;
            StartsCorrectly = false;
            RuaDefined = false;
            MailtoRua = new List<string>();
            HttpRua = new List<string>();
            InvalidRua = new List<string>();
            UnknownTags = new List<string>();
            RuaHttpStatus = new Dictionary<string, int>(System.StringComparer.OrdinalIgnoreCase);
            DnsRecordTtl = null;
            CnameTtl = null;
            IsCnameResolved = false;

            if (dnsResults == null) {
                logger.WriteVerbose("DNS query returned no results.");
                return;
            }

            var allRecords = dnsResults.ToList();

            // Capture CNAME TTL before filtering
            var cnameRecords = allRecords.Where(r => r.Type == DnsRecordType.CNAME).ToList();
            if (cnameRecords.Any()) {
                IsCnameResolved = true;
                CnameTtl = cnameRecords.Min(r => r.TTL);
            }

            var allTxtRecords = allRecords.Where(r => r.Type == DnsRecordType.TXT).ToList();
            var recordList = allTxtRecords
                .Where(r => r.Type == DnsRecordType.TXT &&
                            r.TxtConcatenatedData.StartsWith("v=TLSRPTv1;", StringComparison.Ordinal))
                .ToList();
            DnsRecordTtl = DnsAnswerTtlHelper.MinPositiveTtl(allTxtRecords, expectedType: DnsRecordType.TXT);
            TlsRptRecordExists = recordList.Any();
            MultipleRecords = recordList.Count > 1;
            if (!TlsRptRecordExists) {
                logger.WriteVerbose("No TLSRPT record found.");
                return;
            }

            logger.WriteInformationCode(TlsRptCodes.RecordPresent, "TLSRPT record present");

            TlsRptRecord = recordList[0].TxtConcatenatedData;
            logger.WriteVerbose($"Analyzing TLSRPT record {TlsRptRecord}");

            if (MultipleRecords) {
                logger.WriteWarningCode(TlsRptCodes.MultipleRecords, "Multiple TLSRPT TXT records found; reporting policy discovery is invalid.");
                return;
            }

            StartsCorrectly = TlsRptRecord?.StartsWith("v=TLSRPTv1;", StringComparison.Ordinal) == true;
            if (StartsCorrectly) {
                logger.WriteInformationCode(TlsRptCodes.RecordStartsV1, "TLSRPT starts with v=TLSRPTv1");
            }

            foreach (var part in (TlsRptRecord ?? string.Empty).Split(';')) {
                var kv = part.Split(new[] { '=' }, 2);
                if (kv.Length == 2) {
                    var key = kv[0].Trim();
                    var value = kv[1].Trim();
                    switch (key.ToLowerInvariant()) {
                        case "rua":
                            RuaDefined = true;
                            AddUriToList(value, MailtoRua, HttpRua, InvalidRua, logger);
                            break;
                        case "v":
                            break;
                        default:
                            var tagPair = $"{key}={value}";
                            if (!UnknownTags.Contains(tagPair)) {
                                UnknownTags.Add(tagPair);
                            }
                            break;
                    }
                } else {
                    var unknown = part.Trim();
                    if (!string.IsNullOrEmpty(unknown) && !UnknownTags.Contains(unknown)) {
                        UnknownTags.Add(unknown);
                    }
                }
            }

            if (MailtoRua.Count > 0) {
                logger.WriteInformationCode(TlsRptCodes.RuaMailtoPresent, $"TLSRPT mailto RUA configured: {MailtoRua.Count} address(es)");
            }
            if (HttpRua.Count > 0) {
                logger.WriteInformationCode(TlsRptCodes.RuaHttpPresent, $"TLSRPT HTTPS RUA configured: {HttpRua.Count} endpoint(s)");
            }

            if (!RuaDefined) {
                logger.WriteWarningCode(TlsRptCodes.MissingRua, "TLSRPT record missing rua tag.");
            }
            if (InvalidRua.Count > 0) {
                logger.WriteWarningCode(TlsRptCodes.InvalidRua, "TLSRPT record contains {0} invalid rua destination(s).", InvalidRua.Count);
            }

            if (CheckEndpoints && HttpRua.Count > 0)
            {
                await ValidateHttpRuaAsync(logger, cancellationToken);
            }

            if (PolicyValid) {
                logger.WriteInformationCode(TlsRptCodes.PolicyValid, "TLSRPT policy valid");
            }
        }

        private async Task ValidateHttpRuaAsync(InternalLogger logger, CancellationToken ct)
        {
            foreach (var url in HttpRua)
            {
                try
                {
                    using var req = new HttpRequestMessage(HttpMethod.Head, url);
                    using var resp = await HttpClient.SendAsync(req, ct).ConfigureAwait(false);
                    RuaHttpStatus[url] = (int)resp.StatusCode;
                    if ((int)resp.StatusCode >= 400)
                    {
                        logger.WriteWarningCode(TlsRptCodes.RuaHttpError, "TLSRPT HTTPS RUA responded with {0}: {1}", (int)resp.StatusCode, url);
                    }
                }
                catch (Exception ex) when (!ct.IsCancellationRequested)
                {
                    RuaHttpStatus[url] = 0;
                    logger.WriteWarningCode(TlsRptCodes.RuaHttpUnreachable, "TLSRPT HTTPS RUA unreachable: {0} ({1})", url, ex.Message);
                }
            }
        }

        private void AddUriToList(string uri, List<string> mailtoList, List<string> httpList, List<string> invalidList, InternalLogger logger) {
            var uris = uri.Split(',');
            foreach (var raw in uris) {
                var u = raw.Trim();
                if (u.StartsWith("mailto:", StringComparison.OrdinalIgnoreCase)) {
                    var part = u.Substring(7);
                    string decoded;
                    try {
                        decoded = Uri.UnescapeDataString(part);
                    } catch (Exception ex) {
                        logger.WriteWarning($"Failed to unescape mailto RUA '{u}': {ex.Message}");
                        invalidList.Add(u);
                        continue;
                    }
                    try {
                        _ = new MailAddress(decoded);
                        mailtoList.Add(decoded);
                    } catch (Exception ex) {
                        logger.WriteWarning($"Invalid mailto RUA '{decoded}': {ex.Message}");
                        invalidList.Add(u);
                    }
                } else if (Uri.TryCreate(u, UriKind.Absolute, out var parsed) &&
                           parsed.Scheme.Equals(Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase)) {
                    httpList.Add(u);
                } else {
                    invalidList.Add(u);
                }
            }
        }
    }
}
