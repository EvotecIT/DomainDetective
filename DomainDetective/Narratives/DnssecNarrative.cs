using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using DomainDetective;
using DomainDetective.Protocols;

namespace DomainDetective.Narratives;

/// <summary>Provides dnssec narrative functionality.</summary>
public static class DnssecNarrative
{
    /// <summary>Provides sections functionality.</summary>
    public sealed class Sections : NarrativeSections { }

    /// <summary>Executes the build operation.</summary>
    public static Sections Build(DnsSecAnalysis? analysis, IEnumerable<Assessment>? assessments = null)
    {
        var subjectCandidate = analysis?.Subject;
        string subject;
        if (subjectCandidate != null && !string.IsNullOrWhiteSpace(subjectCandidate))
        {
            subject = subjectCandidate;
        }
        else
        {
            subject = "(domain)";
        }
        var title = $"DNSSEC Report — {subject}";
        var subtitle = "DNSSEC Assessment";
        var category = "DNS Security";
        var keywords = $"DNSSEC, DNS, security, DomainDetective, {subject}";
        var creator = "DomainDetective";
        var intro = "Domain Name System Security Extensions (DNSSEC) add digital signatures to DNS records to verify their integrity.";
        var why = "Valid DNSSEC signatures help protect users from forged DNS responses and cache poisoning.";

        var hi = new List<string>();
        var det = new List<string>();
        var positives = new List<string>();
        var negatives = new List<string>();
        var remediations = new List<string>();

        if (analysis == null)
        {
            return new Sections
            {
                Introduction = intro,
                WhyItMatters = why,
                Highlights = new List<string> { "No DNSSEC data available." },
                Details = det,
                References = DefaultRefs()
            };
        }

        hi.Add(analysis.DsRecords.Count > 0 ? "DS record present at parent." : "No DS record found at parent.");

        if (analysis.DnsKeys.Count > 0)
        {
            var algs = new List<string>();
            foreach (var key in analysis.DnsKeys)
            {
                var parts = key.Split(new[] { ' ' }, StringSplitOptions.RemoveEmptyEntries);
                if (parts.Length <= 3)
                {
                    continue;
                }
                // DnsClientX writes algorithms it knows by mnemonic and the rest by number.
                var name = int.TryParse(parts[2], NumberStyles.Integer, CultureInfo.InvariantCulture, out var alg)
                    ? DNSKeyAnalysis.AlgorithmName(alg)
                    : parts[2].ToUpperInvariant();
                if (!string.IsNullOrEmpty(name))
                {
                    algs.Add(name);
                }
            }
            var distinct = algs.Distinct().ToList();
            hi.Add(distinct.Count > 0
                ? $"Key algorithms: {string.Join(", ", distinct)}."
                : "Key algorithms: unknown.");
        }
        else
        {
            hi.Add("No DNSKEY records returned.");
        }

        hi.Add(analysis.ValidationStatus switch {
            DnssecValidationStatus.Secure => "DnsClientX locally authenticated the subject response and enclosing-zone evidence.",
            DnssecValidationStatus.Insecure => "The subject is not DNSSEC protected; no bogus chain was established.",
            DnssecValidationStatus.Bogus => "DNSSEC evidence is present but failed authentication or DS/DNSKEY matching.",
            _ => "DNSSEC state could not be established conclusively."
        });
        if (!string.IsNullOrWhiteSpace(analysis.ValidatedZone)) {
            det.Add($"Closest enclosing DNSKEY zone: {analysis.ValidatedZone}");
            det.Add($"Validation evidence: {analysis.ValidationMethod}");
        }
        if (analysis.SubjectAuthenticData) {
            det.Add("The resolver set the Authenticated Data (AD) flag on the subject response.");
        }
        if (analysis.DsMatch) {
            hi.Add("DS and DNSKEY match.");
        } else if (analysis.DsRecords.Count > 0) {
            hi.Add("Local validation did not confirm a DS and DNSKEY match.");
        }
        int answered = analysis.NameServers.Count(server => server.Answered);
        if (answered > 0)
        {
            int complete = analysis.NameServers.Count(server => server.Complete);
            int faulty = analysis.NameServers.Count(server => server.Problem != null);
            hi.Add(analysis.DsRecords.Count == 0
                ? $"{answered} of {analysis.NameServers.Count} name servers answered. Their signatures were not checked, because the parent zone has no DS records."
                : faulty == 0 && complete == 0
                ? $"{answered} of {analysis.NameServers.Count} name servers answered, but none of them completely."
                : faulty == 0
                ? $"{complete} of {analysis.NameServers.Count} name servers were checked; their keys and signature dates are in order."
                : $"{faulty} of {analysis.NameServers.Count} name servers send DNSSEC data that breaks validation.");
        }
        if (analysis.KeyExpiresSoon)
        {
            hi.Add("Some signatures expire soon.");
        }

        if (analysis.DsRecords.Count > 0)
        {
            det.AddRange(analysis.DsRecords.Select((d, i) => $"DS[{i + 1}]: {d}"));
        }

        var refs = DefaultRefs();

        try
        {
            var assess = assessments ?? analysis.Assessments;
            (positives, negatives, remediations) = AssessmentSplit.SplitTitles(assess);
        }
        catch
        {
        }

        return new Sections
        {
            Title = title,
            Subtitle = subtitle,
            Category = category,
            Keywords = keywords,
            Creator = creator,
            Introduction = intro,
            WhyItMatters = why,
            Highlights = hi,
            Details = det,
            References = refs,
            Positives = positives,
            Negatives = negatives,
            Remediations = remediations
        };
    }

    private static List<string> DefaultRefs() => new()
    {
        "https://www.rfc-editor.org/rfc/rfc4033",
        "https://www.rfc-editor.org/rfc/rfc4035"
    };
}
