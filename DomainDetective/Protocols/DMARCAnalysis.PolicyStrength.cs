using System;
using System.Linq;
using System.Net.Http;
using System.Threading;
using System.Threading.Tasks;

namespace DomainDetective;

public partial class DmarcAnalysis {
    private void RemovePolicyFindings() => Assessments.RemoveAll(static assessment => assessment.Code is DmarcCodes.PolicyReject
        or DmarcCodes.PolicyQuarantine or DmarcCodes.PolicyNone or DmarcCodes.SubdomainPolicyNone);

    /// <summary>
    /// Whether the <c>sp</c> and <c>np</c> tags of this record have an effect. Receivers read them only from the record of the
    /// organizational domain, so a subdomain with its own record cannot set them. True while that domain is not known.
    /// </summary>
    public bool SubdomainPolicyApplies => OrganizationalDomain == null || PolicyDomain == null || SameDomain(OrganizationalDomain, PolicyDomain);

    /// <summary>Warns when mail that fails the checks is still delivered, for the domain itself or for its subdomains.</summary>
    private void AddUnprotectedPolicyFinding(bool subjectIsSubdomain) {
        if (WeakPolicy && subjectIsSubdomain && IsPolicyValid && !IsNone(PolicyShort)) {
            // Changing p= would not help here.
            bool nonexistentDecides = SubjectDomainExists == false && !string.IsNullOrWhiteSpace(NonexistentPolicyShort);
            AddPolicyWarning(DmarcCodes.SubdomainPolicyNone, $"The policy for subdomains ({(nonexistentDecides ? "np=" + NonexistentPolicyShort : "sp=" + SubPolicyShort)}"
                + $"{(IsTestMode ? " in test mode" : string.Empty)}) applies here: mail that fails the checks is still delivered.");
            return;
        }
        if (WeakPolicy) {
            string reason = IsTestMode && IsPolicyValid && !PolicyShort.Equals("none", StringComparison.OrdinalIgnoreCase) ? "The DMARC policy is in test mode (t=y)" : "The DMARC policy only monitors (none)";
            bool reports = MailtoRua?.Count > 0 || HttpRua?.Count > 0;
            AddPolicyWarning(DmarcCodes.PolicyNone, reason + ": mail that fails the checks is still delivered."
                + (reports ? string.Empty : " Without a report address (rua) this policy does not even report it."));
            return;
        }
        if (!IsPolicyValid || subjectIsSubdomain || !SubdomainPolicyApplies) {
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

    /// <summary>Finds the organizational domain when what subdomains get depends on it and it is not known yet.</summary>
    private async Task<bool> FindOrganizationalDomainAsync(string? domain, Func<string, string>? getOrgDomain,
        Func<string, CancellationToken, Task<string>>? getOrgDomainAsync, InternalLogger? logger, CancellationToken cancellationToken) {
        // An sp or np that only softens reject to quarantine gives no warning, but still lowers the protection.
        bool softened = IsPolicyValid && PolicyShort == "reject" && (SubPolicyShort == "quarantine" || NonexistentPolicyShort == "quarantine")
            && domain != null && PolicyDomain != null && SameDomain(domain, PolicyDomain);
        if (domain == null || OrganizationalDomain != null || !softened && !Assessments.Any(static item => item.Code == DmarcCodes.SubdomainPolicyNone)) {
            return false;
        }
        try {
            OrganizationalDomain = getOrgDomainAsync != null ? await getOrgDomainAsync(domain, cancellationToken).ConfigureAwait(false) : getOrgDomain?.Invoke(domain);
        } catch (Exception ex) when (!cancellationToken.IsCancellationRequested
            && (ex is DnsQueryFailureException || ex is TimeoutException || ex is HttpRequestException || ex is TaskCanceledException)) {
            // The policy itself was read.
            logger?.WriteVerbose("Organizational domain of {0} could not be determined: {1}", domain, ex.Message);
        }
        return OrganizationalDomain != null;
    }

    private static bool SameDomain(string first, string second) =>
        string.Equals(first.TrimEnd('.'), second.TrimEnd('.'), StringComparison.OrdinalIgnoreCase);

    private void AddPolicyWarning(string code, string message) => Assessments.Add(new Assessment {
        Severity = AssessmentSeverity.Warning, Category = "DMARC", Target = Subject, Code = code, Message = message
    });
}
