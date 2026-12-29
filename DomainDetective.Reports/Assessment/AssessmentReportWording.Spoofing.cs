using System;
using System.Globalization;
using System.Linq;

namespace DomainDetective.Reports;

/// <summary>What happens to mail that pretends to come from the domain or a name below it.</summary>
internal enum SpoofingProtection {
    /// <summary>Not checked, or the evidence is incomplete.</summary>
    Unknown,
    /// <summary>Such mail is delivered.</summary>
    None,
    /// <summary>Only some of it is stopped, or only for some names.</summary>
    Partial,
    /// <summary>All of it is at least sent to spam.</summary>
    Quarantined,
    /// <summary>All of it is rejected.</summary>
    Rejected
}

public static partial class AssessmentReportWording {
    /// <summary>
    /// How far the domain is protected against spoofed mail. Anything that weakens the policy lowers the answer, and
    /// incomplete evidence never leads to a claim of protection.
    /// </summary>
    internal static SpoofingProtection SpoofingProtectionOf(DomainAssessment domain) {
        CheckAssessment? dmarc = domain.Checks.FirstOrDefault(static c => c.Key == "dmarc");
        CheckAssessment? spf = domain.Checks.FirstOrDefault(static c => c.Key == "spf");
        if (dmarc == null) {
            return SpoofingProtection.Unknown;
        }
        // Mail from any server passes SPF then, and with it DMARC.
        if (spf != null && LetsAnyoneSend(spf)) {
            return SpoofingProtection.None;
        }
        if (dmarc.Outcome == CheckOutcome.Incomplete || IsPolicy(Metric(dmarc, "Record"), "Unknown")) {
            return SpoofingProtection.Unknown;
        }
        // The policy that applies to this domain, also when it comes from the parent. Missing, invalid and duplicate
        // records have none.
        string? policy = Metric(dmarc, "Policy");
        if (dmarc.Outcome == CheckOutcome.Error || !Enforces(policy)) {
            return SpoofingProtection.None;
        }
        if (!dmarc.EvidenceComplete || spf is { EvidenceComplete: false }) {
            return SpoofingProtection.Unknown;
        }
        int? percent = int.TryParse(Metric(dmarc, "Applied to")?.TrimEnd('%'), NumberStyles.None, CultureInfo.InvariantCulture, out int value) ? value : null;
        // What the percentage leaves out gets the next weaker policy, which is none for quarantine.
        if (percent == 0 && IsPolicy(policy, "quarantine")) {
            return SpoofingProtection.None;
        }
        string? subdomains = Metric(dmarc, "Subdomains")?.Replace(" (inherited)", string.Empty);
        string? nonexistent = Fact(dmarc, "Non-existent subdomains (np)");
        if (subdomains == DmarcAreaModule.SubdomainPolicyOfParent) {
            // The record decides only about this domain, so only its own policy counts.
            subdomains = policy;
            nonexistent = null;
        }
        bool nonexistentOpen = IsPolicy(nonexistent, "No policy") || IsPolicy(nonexistent, "Quarantine") && Fact(dmarc, "Test mode") != null;
        if (percent != 100 || !Enforces(subdomains) || nonexistentOpen
            || HasFinding(dmarc, "DMARC.SubdomainPolicy.None") || spf != null && HasFinding(spf, "SPF.Range.Broad")) {
            return SpoofingProtection.Partial;
        }
        return IsPolicy(policy, "reject") && IsPolicy(subdomains, "reject") && !IsPolicy(nonexistent, "Quarantine")
            ? SpoofingProtection.Rejected : SpoofingProtection.Quarantined;
    }

    private static bool LetsAnyoneSend(CheckAssessment spf) => HasFinding(spf, "SPF.Policy.Open");

    private static bool HasFinding(CheckAssessment check, string code) => check.Findings.Any(finding => !finding.IsEvidenceGap && finding.Code == code);

    private static bool Enforces(string? policy) => IsPolicy(policy, "reject") || IsPolicy(policy, "quarantine");

    private static bool IsPolicy(string? policy, string value) => string.Equals(policy, value, StringComparison.OrdinalIgnoreCase);
}
