using System.Collections.Generic;
using ConsoleMonster.Layout;
using DomainDetective.Views;

namespace DomainDetective.Reports.Console;

/// <summary>Finds the terminal view for a result.</summary>
public static class ResultConsoleView {
    /// <summary>Builds the view, or returns null when the result has none of its own.</summary>
    /// <param name="result">An inventory, baseline, registration, SPF server or email address result.</param>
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
        _ => null
    };
}
