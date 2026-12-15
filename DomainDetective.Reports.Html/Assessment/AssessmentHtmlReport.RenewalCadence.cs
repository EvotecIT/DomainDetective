using System;
using System.Globalization;
using System.Linq;
using DomainDetective.Reports;
using HtmlForgeX;

namespace DomainDetective.Reports.Html;

public static partial class AssessmentHtmlReport {
    private const int RenewalNamesPerIssuer = 10;

    private const string PartialHistoryNote = "Some certificate transparency answers were capped or partial, so a few series may show fewer renewals than they had.";

    /// <summary>
    /// Answers which certificate series across every domain are renewed by hand, with the next lifetime step and the
    /// renewals it needs; automated and unclassified series are counted rather than listed.
    /// </summary>
    private static void RenderRenewalCadence(AppPage page, DomainAssessmentReport report, CertificateRenewalSummary renewal, CheckIds ids) {
        page.Section("Certificate renewal", section => {
            section.Headline(renewal.Headline, headline => headline.Summary = renewal.Impact);
            section.KpiStrip(kpis => {
                kpis.Kpi("Renewed by hand", N(renewal.Manual), kpi => kpi.Tone = renewal.Manual > 0 ? Tone.Warning : Tone.Success);
                kpis.Kpi("Renewed automatically", N(renewal.Automated), kpi => kpi.Tone = renewal.Automated > 0 ? Tone.Success : Tone.Muted);
                if (renewal.Irregular > 0) kpis.Kpi("Renewed irregularly", N(renewal.Irregular));
                if (renewal.InsufficientHistory > 0) kpis.Kpi("Not enough history yet", N(renewal.InsufficientHistory), kpi => kpi.Tone = Tone.Muted);
            });
            if (renewal.Manual > 0) {
                string step = renewal.NextStep is { } next
                    ? $"at least {next.MinimumRenewalsPerYear} renewals a year each from {next.EffectiveText} ({next.MaximumValidityDays}-day limit)"
                    : $"at least {renewal.CurrentStep.MinimumRenewalsPerYear} renewals a year each ({renewal.CurrentStep.MaximumValidityDays}-day limit)";
                section.Text($"{Series(renewal.Manual)} renewed by hand · needs {step}", text => text.Tone = Tone.Warning);
                section.Text(renewal.OwnerAction);
                // Soonest expiry first: that is the next one somebody has to renew.
                var rows = renewal.ByIssuer.SelectMany(static g => g.Series.Select(s => (Issuer: g.Name, Series: s)))
                    .OrderBy(static row => row.Series.NextExpiryUtc ?? DateTimeOffset.MaxValue).ToList();
                section.Table(rows, table => {
                    table.Label = "Certificates renewed by hand";
                    table.Column("Certificate", static row => row.Series.Name);
                    table.Column("Domain", static row => row.Series.Domain, c => c.CellTarget = row => DomainLink(report, ids, row.Series.Domain));
                    table.Column("Issuer", static row => row.Issuer);
                    table.Column("Renewed", static row => row.Series.CadenceText);
                    table.Column("Expires", static row => row.Series.NextExpiryUtc?.UtcDateTime.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture));
                });
                if (renewal.ByDomain.Count > 1) {
                    section.Text("Renewed by hand per domain: " + CertificateRenewalSummary.DomainLine(renewal.ByDomain, RenewalNamesPerIssuer), Quiet);
                }
            }
            if (renewal.HistoryPartial) section.Text(PartialHistoryNote, Quiet);
        });
    }

    private static string? DomainLink(DomainAssessmentReport report, CheckIds ids, string? domain) =>
        report.Domains.FirstOrDefault(d => string.Equals(d.Domain, domain, StringComparison.OrdinalIgnoreCase)) is { } target ? "#" + ids.Domain(target) : null;

    private static string Series(int count) => count == 1 ? "1 series" : N(count) + " series";
}
