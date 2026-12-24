using System.Collections.Generic;
using ConsoleMonster.Layout;
using DomainDetective.Views;

namespace DomainDetective.Reports.Console;

/// <summary>Finds the terminal view for a result.</summary>
public static class ResultConsoleView {
    /// <summary>Builds the view, or returns null when the object is not a result.</summary>
    /// <param name="result">Result of a check, lookup, inventory or baseline.</param>
    public static IWidget? Build(object? result) => result switch {
        CertificateInventorySummary summary => CertificateInventoryConsoleView.Build(summary),
        CertificateInventoryRiskSummary risk => CertificateInventoryConsoleView.Build(risk),
        CertificateInventoryDiffSummary diff => CertificateInventoryConsoleView.Build(diff),
        CertificateInventoryDriftSummary drift => CertificateInventoryConsoleView.Build(drift),
        CertificateInventoryPolicySummary policy => CertificateInventoryConsoleView.Build(policy),
        CertificateInventoryPolicyDriftSummary policyDrift => CertificateInventoryConsoleView.Build(policyDrift),
        CertificateInventoryReuseSummary reuse => CertificateInventoryConsoleView.Build(reuse),
        CertificateInventoryCaptureResult capture => CertificateInventoryConsoleView.Build(capture),
        DesiredStateInfo state => DesiredStateConsoleView.Build(state),
        WhoisInfo whois => LookupConsoleView.Build(whois),
        RdapInfo rdap => LookupConsoleView.Build(rdap),
        SpfHostEvaluation spf => LookupConsoleView.Build(spf),
        EmailAddressValidationAnalysis email => LookupConsoleView.Build(email),
        RdapIpNetwork network => RdapConsoleView.Build(network),
        RdapAutnum system => RdapConsoleView.Build(system),
        RdapEntity entity => RdapConsoleView.Build(entity),
        RdapNameserver server => RdapConsoleView.Build(server),
        DomainDetective.Network.IpSubnetInfo subnet => SubnetConsoleView.Build(subnet),
        DomainDetective.Network.IpSubnetMatch match => SubnetConsoleView.Build(match),
        DmarcForensicReport failure => EvidenceConsoleView.Build(failure),
        SmimeCertificateAnalysis certificate => EvidenceConsoleView.Build(certificate),
        CertificateInfo { ProvidedCertificateInspection: true } file => EvidenceConsoleView.Build(file),
        null => null,
        _ => MessageEvidenceReport.TryCreate(result) is { } message ? MessageConsoleView.Build(message) : CheckConsoleView.Build(result)
    };
}
