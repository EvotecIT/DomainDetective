using System.Collections.Generic;
using System.Globalization;
using System.Linq;

namespace DomainDetective.CLI;

internal static partial class CommandUtilities {
    /// <summary>
    /// After a run over several domains, answers the Chrome P-256 question for all of them at once: how many websites are
    /// served through a P-256 CA key, grouped by the CA certificate that causes it, and how many are not.
    /// </summary>
    internal static void WriteChromeP256Summary(IReadOnlyList<DomainHealthCheckRun> runs) {
        var sites = runs
            .Where(static run => run.HealthCheck != null && HasWebsiteCertificate(run.HealthCheck))
            .Select(static run => ChromeP256Exposure.Site(run.DomainName, run.HealthCheck!.CertificateAnalysis))
            .ToList();
        if (runs.Count < 2 || sites.Count == 0) return;
        WriteChromeP256Summary(ChromeP256Exposure.Summarize(sites));
    }

    internal static void WriteChromeP256Summary(ChromeP256Summary summary) {
        var rows = new List<IWidget> {
            TextBlock.FromMarkup($"[strong]{Markup.Escape(summary.Headline)}[/]"),
            TextBlock.FromMarkup($"[muted]{Markup.Escape(ChromeP256Exposure.Impact)}[/]")
        };
        // One block per CA rather than a table: the thumbprint and long domain lists stay readable at 80 columns, and
        // domains wrap only between names.
        foreach (ChromeP256CaGroup group in summary.Groups) {
            string domains = group.Domains.Count == 1 ? "1 domain" : group.Domains.Count.ToString("N0", CultureInfo.InvariantCulture) + " domains";
            rows.Add(TextBlock.Plain(string.Empty));
            rows.Add(TextBlock.FromMarkup($"[warn]{Markup.Escape(group.Name)}[/] [muted]· {domains}[/]"));
            rows.Add(TextBlock.FromMarkup(
                $"  [muted]{Markup.Escape(group.Role.ToLowerInvariant())} · {Markup.Escape(group.Key)} · expires {group.NotAfterUtc.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture)}[/]"));
            if (group.Thumbprint.Length > 0) rows.Add(TextBlock.FromMarkup($"  [muted]SHA-1 {Markup.Escape(group.Thumbprint)}[/]"));
            rows.Add(new Padding(TextBlock.FromMarkup(Markup.Escape(string.Join(", ", group.Domains))), left: 2, right: 0));
        }
        if (summary.Groups.Count > 0) {
            rows.Add(TextBlock.Plain(string.Empty));
            rows.Add(TextBlock.FromMarkup($"[muted]{Markup.Escape(ChromeP256Exposure.OwnerAction)}[/]"));
        }
        var counts = new List<string> { $"{summary.NotAffected.ToString("N0", CultureInfo.InvariantCulture)} not affected (no P-256 CA key)" };
        if (summary.NotPublic > 0) counts.Add($"{summary.NotPublic.ToString("N0", CultureInfo.InvariantCulture)} on a chain that does not end in a public root");
        if (summary.NotEvaluated > 0) counts.Add($"{summary.NotEvaluated.ToString("N0", CultureInfo.InvariantCulture)} without a complete chain");
        rows.Add(TextBlock.Plain(string.Join(" · ", counts)));
        Terminal.Write(new Panel(new Rows(rows.ToArray()), "CHROME P-256 CA KEYS"));
    }

    private static bool HasWebsiteCertificate(DomainHealthCheck hc)
        => OutputFormatters.HasCompletedCheck(hc, HealthCheckType.CERT) || OutputFormatters.HasCompletedCheck(hc, HealthCheckType.WEBSITE);
}
