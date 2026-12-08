using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using Spectre.Console;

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
        summary.HistoryPartial = timelines.Any(static analysis => analysis.ResultsCapped || analysis.PartialResults);
        WriteRenewalCadenceSummary(summary);
    }

    internal static void WriteRenewalCadenceSummary(CertificateRenewalSummary summary) {
        var rows = new List<Spectre.Console.Rendering.IRenderable> {
            new Markup($"[bold]{Markup.Escape(summary.Headline)}[/]"),
            new Markup($"[grey]{Markup.Escape(summary.Impact)}[/]")
        };
        // One block per issuer, one line per name: names never wrap mid-word at 80 columns, and the facts follow on the
        // next line so a long name does not push them off the edge.
        foreach (CertificateRenewalGroup group in summary.ByIssuer) {
            rows.Add(new Text(string.Empty));
            rows.Add(new Markup($"[yellow bold]{Markup.Escape(group.Name)}[/] [grey]· {Markup.Escape(SeriesCount(group.Series.Count))} renewed by hand[/]"));
            foreach (CertificateRenewalSeries series in group.Series.OrderBy(static s => s.NextExpiryUtc ?? DateTimeOffset.MaxValue).Take(NamesPerIssuer)) {
                rows.Add(new Padder(new Markup(Markup.Escape(series.Name)), new Padding(2, 0, 0, 0)));
                rows.Add(new Padder(new Markup($"[grey]{Markup.Escape(Facts(series))}[/]"), new Padding(4, 0, 0, 0)));
            }
            if (group.Series.Count > NamesPerIssuer) {
                rows.Add(new Padder(new Markup($"[grey]and {N(group.Series.Count - NamesPerIssuer)} more[/]"), new Padding(2, 0, 0, 0)));
            }
        }
        if (summary.ByDomain.Count > 1) {
            rows.Add(new Text(string.Empty));
            rows.Add(new Markup("[grey]By domain:[/] " + Markup.Escape(CertificateRenewalSummary.DomainLine(summary.ByDomain, NamesPerIssuer))));
        }
        if (summary.Manual > 0) {
            rows.Add(new Text(string.Empty));
            rows.Add(new Markup($"[grey]{Markup.Escape(summary.OwnerAction)}[/]"));
        }
        rows.Add(new Text(string.Empty));
        var counts = new List<string> { $"{N(summary.Automated)} renewed automatically" };
        if (summary.Irregular > 0) counts.Add($"{N(summary.Irregular)} irregular");
        if (summary.InsufficientHistory > 0) counts.Add($"{N(summary.InsufficientHistory)} without enough history");
        rows.Add(new Markup(Markup.Escape(string.Join(" · ", counts))));
        if (summary.HistoryPartial) {
            rows.Add(new Markup("[grey]Some CT answers were capped or partial; a few series may show fewer renewals than they had.[/]"));
        }
        AnsiConsole.Write(new Panel(new Rows(rows)) {
            Header = new PanelHeader("CERTIFICATE RENEWAL"),
            Expand = true
        });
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

    private static string N(int value) => value.ToString("N0", CultureInfo.InvariantCulture);
}
