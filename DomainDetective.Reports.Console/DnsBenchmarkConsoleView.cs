using System;
using System.Collections.Generic;
using System.Linq;
using ConsoleMonster.Layout;
using ConsoleMonster.Styling;
using ConsoleMonster.Text;
using ConsoleMonster.Widgets;
using DomainDetective.Network;

namespace DomainDetective.Reports.Console;

/// <summary>Draws a DNS benchmark in the terminal: which server to use, how fast each one is, and which ones left questions open.</summary>
public static class DnsBenchmarkConsoleView {
    /// <summary>Builds the view.</summary>
    /// <param name="summary">The ranked servers.</param>
    public static IWidget Build(DnsBenchmarkSummary summary) {
        if (summary == null) throw new ArgumentNullException(nameof(summary));
        IReadOnlyList<DnsBenchmarkServer> servers = summary.Servers;
        var transports = servers.Where(static server => server.Transport != null).GroupBy(static server => Transport(server.Transport!)).ToList();
        var page = new Rows { Gap = 1 };
        page.Add(new HeaderBar("DNS benchmark") {
            Subtitle = transports.Count == 1 ? transports[0].Key : string.Empty,
            Detail = $"{ViewParts.Plural(servers.Count, "server")}, {ViewParts.Plural(servers.Count == 0 ? 0 : servers.Max(static server => server.Questions), "question")} each"
        });

        (StatusKind status, string title, string text) = Verdict(summary);
        var verdict = new Rows { Gap = 1 };
        verdict.Add(ViewParts.Finding(status, title, string.Empty, text));
        if (Current(summary) is { } current) {
            verdict.Add(ViewParts.Finding(current.Status, current.Title, string.Empty, current.Text));
        }
        page.Add(new Panel(verdict, "Result"));

        page.Add(ViewParts.Pair(
            new Panel(Bars(servers, static server => server.MedianMs, rated: true), "Typical answer (median)"),
            new Panel(Bars(servers, static server => server.Percentile95Ms, rated: false), "Slow answer (95th percentile)")));
        if (transports.Count > 1) {
            // Encryption takes time, so the reader has to know who used it.
            page.Add(TextBlock.Plain(string.Join(". ", transports.Select(static group => $"{group.Key}: {string.Join(", ", group.Select(static server => server.Name))}")) + ".", ThemeToken.Muted));
        }

        List<DnsBenchmarkServer> incomplete = servers.Where(static server => server.Answered < server.Questions).ToList();
        if (incomplete.Count > 0) {
            var missing = new Rows();
            foreach (DnsBenchmarkServer server in incomplete) {
                missing.Add(ViewParts.Finding(server.Answered == 0 ? StatusKind.Fail : server.Standing == DnsBenchmarkStanding.Unreliable ? StatusKind.Warn : StatusKind.Info,
                    server.Name, $"{ViewParts.Number(server.Questions - server.Answered)} of {ViewParts.Number(server.Questions)} without a usable answer", string.Empty));
            }
            page.Add(new Panel(missing, "Unanswered questions"));
        }
        return page;
    }

    private static (StatusKind Status, string Title, string Text) Verdict(DnsBenchmarkSummary summary) {
        List<DnsBenchmarkServer> best = summary.Servers.Where(static server => server.Standing is DnsBenchmarkStanding.Fastest or DnsBenchmarkStanding.AsFast).ToList();
        switch (summary.Verdict) {
            case DnsBenchmarkVerdict.NoneReliable:
                return (StatusKind.Fail, "No server answered reliably", "Check the connection. Some networks block DNS servers other than their own.");
            case DnsBenchmarkVerdict.TooFewAnswers:
                return (StatusKind.Info, "Too few answers to compare", "Ask more questions with --attempts or --domains.");
            case DnsBenchmarkVerdict.OnlyOneReliable when summary.Servers.Count == 1:
                return (StatusKind.Info, $"{best[0].Name} typically answers in {Time(best[0].MedianMs!.Value)}", "Add other servers with --servers to compare it.");
            case DnsBenchmarkVerdict.OnlyOneReliable:
                return (StatusKind.Info, best[0].IsCurrent ? "Only the server you use now is reliable" : $"Only {best[0].Name} is reliable",
                    $"It typically answers in {Time(best[0].MedianMs!.Value)}. The others left too many questions unanswered to compare their speed.");
            case DnsBenchmarkVerdict.Clear:
                DnsBenchmarkServer next = summary.Servers.First(static server => server.Standing == DnsBenchmarkStanding.Slower);
                return (StatusKind.Pass, best[0].IsCurrent ? "The server you use now is the fastest" : $"{best[0].Name} is the fastest",
                    $"It typically answers in {Time(best[0].MedianMs!.Value)}, {Time(next.MedianMs!.Value - best[0].MedianMs!.Value)} sooner than {next.Name}.");
            default:
                return (StatusKind.Info, "Too close to call", $"There is no clear difference between {Names(best)}. It is too small to notice, or may be chance.");
        }
    }

    private static (StatusKind Status, string Title, string Text)? Current(DnsBenchmarkSummary summary) {
        DnsBenchmarkServer? current = summary.Servers.FirstOrDefault(static server => server.IsCurrent);
        if (current == null || summary.Servers.Count == 1 || summary.Verdict is DnsBenchmarkVerdict.NoneReliable or DnsBenchmarkVerdict.TooFewAnswers) {
            return null;
        }
        DnsBenchmarkServer best = summary.Servers[0];
        string[] missing = current.Found.Except(best.Found, StringComparer.OrdinalIgnoreCase).ToArray();
        return current.Standing switch {
            DnsBenchmarkStanding.Fastest => null,
            DnsBenchmarkStanding.AsFast when summary.Verdict == DnsBenchmarkVerdict.OnlyOneReliable => null,
            DnsBenchmarkStanding.Slower when missing.Length > 0 => (StatusKind.Warn, "Faster, but it did not return every record",
                $"{WithAddress(best)} returned no {string.Join(", ", missing)}, which the server you use now does."),
            DnsBenchmarkStanding.AsFast => (StatusKind.Pass, "No reason to change", "The server you use now is as fast as any of the others."),
            DnsBenchmarkStanding.Slower => (StatusKind.Warn, "You could switch", $"{WithAddress(best)} typically answers {Time(current.MedianMs!.Value - best.MedianMs!.Value)} sooner than the server you use now. Names that only your network knows may not work there, and any filtering that your server does is lost."),
            _ => (StatusKind.Warn, "The server you use now is not reliable", $"It left {ViewParts.Number(current.Questions - current.Answered)} of {ViewParts.Number(current.Questions)} questions without a usable answer.")
        };
    }

    private static BarChart Bars(IEnumerable<DnsBenchmarkServer> servers, Func<DnsBenchmarkServer, double?> time, bool rated) {
        var bars = new BarChart { Unit = " ms" };
        foreach (DnsBenchmarkServer server in servers.OrderBy(server => time(server) ?? double.MaxValue)) {
            string label = server.IsCurrent ? WithAddress(server) : server.Name;
            if (time(server) is not { } value) {
                bars.Missing(label, "no answer");
                continue;
            }
            bars.Add(RichText.Plain(label), Rounded(value), server.Standing switch {
                DnsBenchmarkStanding.Unreliable => ThemeToken.Warn,
                DnsBenchmarkStanding.Fastest or DnsBenchmarkStanding.AsFast when rated => ThemeToken.Pass,
                _ => ThemeToken.Series1
            });
        }
        return bars;
    }

    private static string Names(IReadOnlyList<DnsBenchmarkServer> servers) =>
        string.Join(", ", servers.Take(servers.Count - 1).Select(static server => server.Name)) + " and " + servers[servers.Count - 1].Name;

    private static string Transport(string transport) => transport.ToUpperInvariant() switch {
        "UDP" or "TCP" => "Plain DNS",
        "DOH" => "DNS over HTTPS",
        "DOT" => "DNS over TLS",
        "DOQ" or "QUIC" => "DNS over QUIC",
        _ => transport
    };

    private static string WithAddress(DnsBenchmarkServer server) =>
        server.Address == null || server.Address == server.Name ? server.Name : $"{server.Name} ({server.Address})";

    private static double Rounded(double milliseconds) => Math.Round(milliseconds, milliseconds < 10 ? 1 : 0);

    private static string Time(double milliseconds) => FormattableString.Invariant($"{Rounded(milliseconds)} ms");
}
