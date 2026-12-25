using System;

namespace DomainDetective;

public partial class DmarcAnalysis {
    private void RemovePolicyFindings() => Assessments.RemoveAll(static assessment => assessment.Code is DmarcCodes.PolicyReject
        or DmarcCodes.PolicyQuarantine or DmarcCodes.PolicyNone or DmarcCodes.SubdomainPolicyNone);

    /// <summary>Warns when mail that fails the checks is still delivered, for the domain itself or for its subdomains.</summary>
    private void AddUnprotectedPolicyFinding(bool subjectIsSubdomain) {
        if (WeakPolicy) {
            string reason = IsTestMode && IsPolicyValid && !PolicyShort.Equals("none", StringComparison.OrdinalIgnoreCase) ? "The DMARC policy is in test mode (t=y)" : "The DMARC policy only monitors (none)";
            bool reports = MailtoRua?.Count > 0 || HttpRua?.Count > 0;
            AddPolicyWarning(DmarcCodes.PolicyNone, reason + ": mail that fails the checks is still delivered."
                + (reports ? string.Empty : " Without a report address (rua) the record has no effect at all."));
            return;
        }
        // Receivers read sp= and np= only from the record of the organizational domain.
        if (!IsPolicyValid || subjectIsSubdomain || OrganizationalDomain != null && PolicyDomain != null
            && !string.Equals(OrganizationalDomain, PolicyDomain, StringComparison.OrdinalIgnoreCase)) {
            return;
        }
        string existing = string.IsNullOrWhiteSpace(SubPolicyShort) ? PolicyShort : SubPolicyShort;
        string nonexistent = string.IsNullOrWhiteSpace(NonexistentPolicyShort) ? existing : NonexistentPolicyShort;
        bool existingOpen = IsNone(existing), nonexistentOpen = IsNone(nonexistent);
        if (!existingOpen && !nonexistentOpen) return;
        string who = existingOpen && nonexistentOpen ? "Subdomains" : existingOpen ? "Existing subdomains" : "Subdomains that do not exist";
        string tag = existingOpen ? "sp=" + existing : "np=" + nonexistent;
        AddPolicyWarning(DmarcCodes.SubdomainPolicyNone,
            $"{who} are not protected ({tag}{(IsTestMode ? " in test mode" : string.Empty)}): mail that fails the checks is still delivered.");

        bool IsNone(string policy) => PolicyWithTestMode(policy).Equals("none", StringComparison.OrdinalIgnoreCase);
    }

    private void AddPolicyWarning(string code, string message) => Assessments.Add(new Assessment {
        Severity = AssessmentSeverity.Warning, Category = "DMARC", Target = Subject, Code = code, Message = message
    });
}
