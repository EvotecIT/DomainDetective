using System.Collections.Generic;
using System.Globalization;
using System.Linq;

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
        var rows = new List<IWidget> {
            TextBlock.FromMarkup($"[strong]{Markup.Escape(summary.Headline)}[/]"),
            TextBlock.FromMarkup("[muted]Readiness information: a classical key exchange is not a failure today.[/]")
        };
        void Block(string label, string token, IReadOnlyCollection<string> domains) {
            if (domains.Count == 0) return;
            rows.Add(TextBlock.Plain(string.Empty));
            rows.Add(TextBlock.FromMarkup($"[{token}]{Markup.Escape(label)}[/] [muted]· {N(domains.Count)}[/]"));
            rows.Add(new Padding(TextBlock.FromMarkup(Markup.Escape(string.Join(", ", domains))), left: 2, right: 0));
        }
        Block("Supported", "pass", summary.Supported);
        Block("Not supported", "muted", summary.NotSupported.Select(static item => $"{item.Domain} ({item.Reason})").ToList());
        Block("Fails a ClientHello offering X25519MLKEM768", "warn", summary.HybridHelloRejected);
        var counts = new List<string> { $"{N(summary.Tls12OrOlderOffered)} still accept TLS 1.2 or older" };
        if (summary.Unknown > 0) counts.Add($"{N(summary.Unknown)} did not answer");
        rows.Add(TextBlock.Plain(string.Empty));
        rows.Add(TextBlock.Plain(string.Join(" · ", counts)));
        Terminal.Write(new Panel(new Rows(rows.ToArray()), "POST-QUANTUM KEY EXCHANGE"));
    }

    private static string N(int value) => value.ToString("N0", CultureInfo.InvariantCulture);
}
