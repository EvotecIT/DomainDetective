using DnsClientX;
using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading.Tasks;

namespace DomainDetective;

/// <summary>
/// Parses and validates contact TXT records.
/// </summary>
/// <para>Part of the DomainDetective project.</para>
/// <remarks>
/// The TXT record format follows draft security.txt guidelines and may include
/// multiple fields such as contact email addresses or policy links.
/// </remarks>
public class ContactInfoAnalysis : IHasAssessments {
    /// <summary>Domain under analysis.</summary>
    public string? Subject { get; set; }
    /// <summary>Raw contact TXT record.</summary>
    public string? ContactRecord { get; private set; }

    /// <summary>True when a contact record was located.</summary>
    public bool RecordExists { get; private set; }

    /// <summary>Parsed key-value fields from the record.</summary>
    public Dictionary<string, string> Fields { get; } = new();

    /// <summary>Collected assessments for this analysis.</summary>
    public List<Assessment> Assessments { get; } = new();
    /// <summary>Represents the recommendations value.</summary>
    public IReadOnlyList<RecommendationAdvice> Recommendations => RecommendationEngine.From(Assessments);

    /// <summary>
    /// Processes TXT records to extract contact information.
    /// </summary>
    public async Task AnalyzeContactRecords(IEnumerable<DnsAnswer> dnsResults, InternalLogger logger) {
        AssessmentCollector.StartRun(this);
        using var _collector = AssessmentCollector.ForAnalysis(logger, this, category: "CONTACT", target: Subject);
        await Task.Yield();

        ContactRecord = null;
        RecordExists = false;
        Fields.Clear();

        if (dnsResults == null) {
            logger?.WriteVerbose("DNS query returned no results.");
            return;
        }

        // An aliased name answers with the CNAME records as well; only the TXT data is the contact record.
        var recordList = dnsResults.Where(static record => record.Type != DnsRecordType.CNAME).ToList();
        RecordExists = recordList.Any();
        if (!RecordExists) {
            logger?.WriteVerbose("No contact record found.");
            return;
        }

        logger?.WriteInformationCode(ContactCodes.RecordFound, "contact TXT record present");

        ContactRecord = string.Join(" ", recordList.Select(r => r.Data));
        logger?.WriteVerbose($"Analyzing contact TXT record {ContactRecord}");

        foreach (var part in (ContactRecord ?? string.Empty).Split(';')) {
            var kv = part.Split(new[] { '=' }, 2);
            if (kv.Length == 2) {
                Fields[kv[0].Trim().ToLowerInvariant()] = kv[1].Trim();
            }
        }

        if (Fields.Count > 0) {
            logger?.WriteInformationCode(ContactCodes.FieldsWellFormed, "contact TXT fields well-formed");
        }
    }
}
