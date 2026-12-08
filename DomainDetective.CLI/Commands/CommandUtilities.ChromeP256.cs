using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using Spectre.Console;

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
        var rows = new List<Spectre.Console.Rendering.IRenderable> {
            new Markup($"[bold]{Markup.Escape(summary.Headline)}[/]"),
            new Markup($"[grey]{Markup.Escape(ChromeP256Exposure.Impact)}[/]")
        };
        if (summary.Groups.Count > 0) {
            var table = new Table().Border(TableBorder.Rounded);
            table.AddColumn("P-256 CA certificate");
            table.AddColumn("Role");
            table.AddColumn("SHA-1 thumbprint");
            table.AddColumn("Expires");
            table.AddColumn(new TableColumn("Domains").RightAligned());
            table.AddColumn("Affected domains");
            foreach (ChromeP256CaGroup group in summary.Groups) {
                table.AddRow(
                    $"[yellow]{Markup.Escape(group.Name)}[/]",
                    Markup.Escape(group.Role),
                    Markup.Escape(group.Thumbprint),
                    group.NotAfterUtc.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture),
                    group.Domains.Count.ToString("N0", CultureInfo.InvariantCulture),
                    Markup.Escape(string.Join(", ", group.Domains)));
            }
            rows.Add(table);
            rows.Add(new Markup($"[grey]{Markup.Escape(ChromeP256Exposure.OwnerAction)}[/]"));
        }
        var counts = new List<string> { $"{summary.NotAffected.ToString("N0", CultureInfo.InvariantCulture)} not affected (no P-256 CA key)" };
        if (summary.NotPublic > 0) counts.Add($"{summary.NotPublic.ToString("N0", CultureInfo.InvariantCulture)} on a chain that does not end in a public root");
        if (summary.NotEvaluated > 0) counts.Add($"{summary.NotEvaluated.ToString("N0", CultureInfo.InvariantCulture)} without an observed chain");
        rows.Add(new Markup(Markup.Escape(string.Join(" · ", counts))));
        AnsiConsole.Write(new Panel(new Rows(rows)) {
            Header = new PanelHeader("CHROME P-256 CA KEYS"),
            Expand = true
        });
    }

    private static bool HasWebsiteCertificate(DomainHealthCheck hc)
        => OutputFormatters.HasCompletedCheck(hc, HealthCheckType.CERT) || OutputFormatters.HasCompletedCheck(hc, HealthCheckType.WEBSITE);
}
