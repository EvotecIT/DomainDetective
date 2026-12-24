using DnsClientX;
using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Text.RegularExpressions;
using System.Threading.Tasks;

namespace DomainDetective {
    /// <summary>
    /// Parses and validates SOA records for a domain.
    /// </summary>
    /// <para>Part of the DomainDetective project.</para>
    public class SOAAnalysis : IHasAssessments {
        /// <summary>Gets or sets the subject value.</summary>
        public string? Subject { get; set; }
        /// <summary>Gets or sets the domain name value.</summary>
        public string? DomainName { get; private set; }
        /// <summary>Gets or sets the primary name server value.</summary>
        public string? PrimaryNameServer { get; private set; }
        /// <summary>Gets or sets the responsible mailbox value.</summary>
        public string? ResponsibleMailbox { get; private set; }
        /// <summary>Gets or sets the serial number value.</summary>
        public long SerialNumber { get; private set; }
        /// <summary>Gets or sets the serial format valid value.</summary>
        public bool SerialFormatValid { get; private set; }
        /// <summary>Gets or sets the serial format suggestion value.</summary>
        public string? SerialFormatSuggestion { get; private set; }
        /// <summary>Gets or sets the refresh value.</summary>
        public int Refresh { get; private set; }
        /// <summary>Gets or sets the retry value.</summary>
        public int Retry { get; private set; }
        /// <summary>Gets or sets the expire value.</summary>
        public int Expire { get; private set; }
        /// <summary>Gets or sets the minimum value.</summary>
        public int Minimum { get; private set; }
        /// <summary>Gets or sets the negative cache ttl value.</summary>
        public int NegativeCacheTtl { get; private set; }
        /// <summary>Gets or sets the record exists value.</summary>
        public bool RecordExists { get; private set; }
        /// <summary>Gets the assessments value.</summary>
        public List<Assessment> Assessments { get; } = new();

        /// <summary>
        /// Reads SOA records and populates analysis properties.
        /// </summary>
        public async Task AnalyzeSoaRecords(IEnumerable<DnsAnswer> dnsResults, InternalLogger logger, IEnumerable<DnsAnswer>? nsResults = null) {
            AssessmentCollector.StartRun(this);
            using var _collector = logger != null ? AssessmentCollector.ForAnalysis(logger, this, category: "SOA") : null;
            await Task.Yield();

            DomainName = null;
            PrimaryNameServer = null;
            ResponsibleMailbox = null;
            SerialNumber = 0;
            SerialFormatValid = false;
            SerialFormatSuggestion = null;
            Refresh = 0;
            Retry = 0;
            Expire = 0;
            Minimum = 0;
            NegativeCacheTtl = 0;
            RecordExists = false;

            if (dnsResults == null) {
                logger?.WriteVerbose("DNS query returned no results.");
                return;
            }

            var soaRecordList = dnsResults.ToList();
            RecordExists = soaRecordList.Any();
            if (!RecordExists) {
                logger?.WriteWarningCode(SOACodes.Missing, "No SOA record found");
                return;
            }

            var record = soaRecordList.First();
            DomainName = record.Name;
            Subject = DomainName;

            var parts = record.Data?.Split(new[] { ' ' }, System.StringSplitOptions.RemoveEmptyEntries);
            if (parts?.Length >= 7) {
                PrimaryNameServer = parts[0].TrimEnd('.');
                ResponsibleMailbox = parts[1].TrimEnd('.');
                var serialText = parts[2];
                long.TryParse(serialText, out var serial);
                int.TryParse(parts[3], out var refresh);
                int.TryParse(parts[4], out var retry);
                int.TryParse(parts[5], out var expire);
                int.TryParse(parts[6], out var minimum);

                SerialNumber = serial;
                SerialFormatValid = Regex.IsMatch(serialText, "^\\d{10}$") &&
                    DateTime.TryParseExact(serialText.Substring(0, 8), "yyyyMMdd", CultureInfo.InvariantCulture, DateTimeStyles.None, out _);
                if (!SerialFormatValid) {
                    SerialFormatSuggestion = "Use YYYYMMDDnn serial format.";
                    logger?.WriteWarningCode(SOACodes.SerialFormatNonStandard, "Serial number is not in YYYYMMDDnn format");
                }
                Refresh = refresh;
                Retry = retry;
                Expire = expire;
                Minimum = minimum;
                NegativeCacheTtl = Math.Min(record.TTL, Minimum);

                if (string.IsNullOrWhiteSpace(PrimaryNameServer) || !PrimaryNameServer!.Contains('.')) {
                    logger?.WriteWarningCode(SOACodes.MnameInvalid, "SOA MNAME appears invalid");
                }
                if (string.IsNullOrWhiteSpace(ResponsibleMailbox) || !ResponsibleMailbox!.Contains('.')) {
                    logger?.WriteWarningCode(SOACodes.RnameInvalid, "SOA RNAME appears invalid");
                }

                // Heuristic extremes based on common practice
                if (Refresh < 1800 || Refresh > 86400) {
                    logger?.WriteWarningCode(SOACodes.RefreshExtreme, "SOA Refresh value is extreme: {0}", Refresh);
                } else {
                    logger?.WriteInformationCode(SOACodes.RefreshSane, "SOA Refresh value is within recommended range: {0}", Refresh);
                }
                if (Retry < 300 || Retry > 7200) {
                    logger?.WriteWarningCode(SOACodes.RetryExtreme, "SOA Retry value is extreme: {0}", Retry);
                } else {
                    logger?.WriteInformationCode(SOACodes.RetrySane, "SOA Retry value is within recommended range: {0}", Retry);
                }
                if (Expire >= 604800 && Expire <= 2419200) {
                    logger?.WriteInformationCode(SOACodes.ExpireSane, "SOA Expire value is within recommended range: {0}", Expire);
                }
                if (Minimum < 60 || Minimum > 86400) {
                    logger?.WriteWarningCode(SOACodes.MinimumExtreme, "SOA Minimum/negative TTL value is extreme: {0}", Minimum);
                }
                if (nsResults != null && !string.IsNullOrWhiteSpace(PrimaryNameServer)) {
                    var nsHosts = nsResults
                        .Select(n => n.Data?.TrimEnd('.'))
                        .Where(n => !string.IsNullOrWhiteSpace(n));
                    if (nsHosts.Any(n => string.Equals(n, PrimaryNameServer, StringComparison.OrdinalIgnoreCase))) {
                        logger?.WriteInformationCode(SOACodes.MnameMatchesNs, "SOA MNAME matches published NS records");
                    }
                }
            }

            if (NegativeCacheTtl == 0) {
                NegativeCacheTtl = Math.Min(record.TTL, Minimum);
            }

            logger?.WriteVerbose($"Analyzed SOA record {record.Data}");
        }
    }
}
