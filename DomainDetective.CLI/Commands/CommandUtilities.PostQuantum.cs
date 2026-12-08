using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using Spectre.Console;

namespace DomainDetective.CLI;

internal static partial class CommandUtilities {
    /// <summary>After a run over several domains, says how many websites negotiate post-quantum key exchange and which do not.</summary>
    internal static void WritePostQuantumSummary(IReadOnlyList<DomainHealthCheckRun> runs) {
        if (runs.Count < 2) return;
        var summary = PostQuantumReadinessSummary.Summarize(runs
            .Where(static run => run.HealthCheck != null && HasWebsiteCertificate(run.HealthCheck))
            .Select(static run => (run.DomainName, run.HealthCheck!.CertificateAnalysis.PostQuantumKeyExchange)));
        if (summary.Evaluated + summary.Unknown == 0) return;
        WritePostQuantumSummary(summary);
    }

    internal static void WritePostQuantumSummary(PostQuantumReadinessSummary summary) {
        var rows = new List<Spectre.Console.Rendering.IRenderable> {
            new Markup($"[bold]{Markup.Escape(summary.Headline)}[/]"),
            new Markup("[grey]Readiness information: a classical key exchange is not a failure today.[/]")
        };
        void Block(string label, string color, IReadOnlyCollection<string> domains) {
            if (domains.Count == 0) return;
            rows.Add(new Text(string.Empty));
            rows.Add(new Markup($"[{color} bold]{Markup.Escape(label)}[/] [grey]· {N(domains.Count)}[/]"));
            rows.Add(new Padder(new Markup(Markup.Escape(string.Join(", ", domains))), new Padding(2, 0, 0, 0)));
        }
        Block("Supported", "green", summary.Supported);
        Block("Not supported", "grey", summary.NotSupported.Select(static item => $"{item.Domain} ({item.Reason})").ToList());
        Block("Fails a ClientHello offering X25519MLKEM768", "yellow", summary.HybridHelloRejected);
        var counts = new List<string> { $"{N(summary.Tls12OrOlderOffered)} still accept TLS 1.2 or older" };
        if (summary.Unknown > 0) counts.Add($"{N(summary.Unknown)} did not answer");
        rows.Add(new Text(string.Empty));
        rows.Add(new Markup(Markup.Escape(string.Join(" · ", counts))));
        AnsiConsole.Write(new Panel(new Rows(rows)) {
            Header = new PanelHeader("POST-QUANTUM KEY EXCHANGE"),
            Expand = true
        });
    }

    private static string N(int value) => value.ToString("N0", CultureInfo.InvariantCulture);
}
