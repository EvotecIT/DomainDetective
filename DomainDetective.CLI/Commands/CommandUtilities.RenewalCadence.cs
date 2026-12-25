using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;

namespace DomainDetective.CLI;

internal static partial class CommandUtilities {
    /// <summary>
    /// After a run over several domains, answers which certificate series are renewed by hand, grouped by issuer, with
    /// the next lifetime step and the renewals a year it needs.
    /// </summary>
    internal static void WriteRenewalCadenceSummary(IReadOnlyList<DomainHealthCheckRun> runs) {
        var timelines = runs
            .Where(static run => run.HealthCheck != null && OutputFormatters.HasCompletedCheck(run.HealthCheck, HealthCheckType.CTTIMELINE))
            .Select(static run => run.HealthCheck!.CtTimelineAnalysis)
            .Where(static analysis => analysis is { QuerySucceeded: true })
            .ToList();
        if (runs.Count < 2 || timelines.Count == 0) return;
        CertificateRenewalSummary summary = CertificateRenewalSummary.Summarize(timelines.SelectMany(static analysis => analysis.RenewalSeries), DateTimeOffset.UtcNow);
        summary.HistoryPartial = timelines.Any(static analysis => analysis.ResultsCapped || analysis.PartialResults || analysis.CurrentCertificatesFailureReason != null);
        WriteRenewalCadenceSummary(summary);
    }

    internal static void WriteRenewalCadenceSummary(CertificateRenewalSummary summary) {
        var rows = new List<IWidget> {
            TextBlock.FromMarkup($"[strong]{Markup.Escape(summary.Headline)}[/]"),
            TextBlock.FromMarkup($"[muted]{Markup.Escape(summary.Impact)}[/]")
        };
        // One block per issuer, one line per name: names never wrap mid-word at 80 columns, and the facts follow on the
        // next line so a long name does not push them off the edge.
        foreach (CertificateRenewalGroup group in summary.ByIssuer) {
            rows.Add(TextBlock.Plain(string.Empty));
            rows.Add(TextBlock.FromMarkup($"[warn]{Markup.Escape(group.Name)}[/] [muted]· {Markup.Escape(SeriesCount(group.Series.Count))} renewed by hand[/]"));
            foreach (CertificateRenewalSeries series in group.Series.OrderBy(static s => s.NextExpiryUtc ?? DateTimeOffset.MaxValue).Take(NamesPerIssuer)) {
                rows.Add(new Padding(TextBlock.FromMarkup(Markup.Escape(series.Name)), left: 2, right: 0));
                rows.Add(new Padding(TextBlock.FromMarkup($"[muted]{Markup.Escape(Facts(series))}[/]"), left: 4, right: 0));
            }
            if (group.Series.Count > NamesPerIssuer) {
                rows.Add(new Padding(TextBlock.FromMarkup($"[muted]and {N(group.Series.Count - NamesPerIssuer)} more[/]"), left: 2, right: 0));
            }
        }
        if (summary.ByDomain.Count > 1) {
            rows.Add(TextBlock.Plain(string.Empty));
            rows.Add(TextBlock.FromMarkup("[muted]By domain:[/] " + Markup.Escape(CertificateRenewalSummary.DomainLine(summary.ByDomain, NamesPerIssuer))));
        }
        if (summary.Manual > 0) {
            rows.Add(TextBlock.Plain(string.Empty));
            rows.Add(TextBlock.FromMarkup($"[muted]{Markup.Escape(summary.OwnerAction)}[/]"));
        }
        rows.Add(TextBlock.Plain(string.Empty));
        var counts = new List<string> { $"{N(summary.Automated)} renewed automatically" };
        if (summary.Irregular > 0) counts.Add($"{N(summary.Irregular)} irregular");
        if (summary.InsufficientHistory > 0) counts.Add($"{N(summary.InsufficientHistory)} without enough history");
        rows.Add(TextBlock.Plain(string.Join(" · ", counts)));
        if (summary.HistoryPartial) {
            rows.Add(TextBlock.FromMarkup("[muted]Some CT answers were capped or partial; a few series may show fewer renewals than they had.[/]"));
        }
        Terminal.Write(new Panel(new Rows(rows.ToArray()), "CERTIFICATE RENEWAL"));
    }

    // Soonest expiry first; the rest are counted so a large issuer does not push the others off the screen.
    private const int NamesPerIssuer = 10;

    private static string Facts(CertificateRenewalSeries series) {
        var parts = new List<string>();
        if (!string.IsNullOrEmpty(series.Domain)) parts.Add(series.Domain!);
        parts.Add(series.CadenceText);
        if (series.NextExpiryUtc.HasValue) parts.Add("expires " + series.NextExpiryUtc.Value.UtcDateTime.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture));
        return string.Join(" · ", parts);
    }

    private static string SeriesCount(int count) => count == 1 ? "1 series" : N(count) + " series";
}
