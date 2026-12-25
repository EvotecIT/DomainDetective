using System;
using System.Collections.Generic;
using System.Linq;
using ConsoleMonster.Layout;
using ConsoleMonster.Styling;
using ConsoleMonster.Text;
using ConsoleMonster.Widgets;
using DnsClientX;

namespace DomainDetective.Reports.Console;

/// <summary>Draws a DNS propagation check in the terminal: how many servers agree, and what the others say.</summary>
public static class DnsPropagationConsoleView {
    private const int MaxAnswers = 6;
    private const int MaxCountries = 12;
    private const int MaxServers = 3;
    private const int MaxSilent = 8;

    /// <summary>Builds the view.</summary>
    /// <param name="domain">Name that was looked up, when known.</param>
    /// <param name="recordType">Record type that was looked up.</param>
    /// <param name="results">One result for each server asked.</param>
    public static IWidget Build(string? domain, DnsRecordType recordType, IReadOnlyCollection<DnsPropagationResult> results) {
        if (results == null) throw new ArgumentNullException(nameof(results));
        List<string> Sent(DnsComparisonEntry server) =>
            results.First(result => result.Answered && result.Server.IPAddress.ToString() == server.IPAddress).Records.OrderBy(static record => record, StringComparer.Ordinal).ToList();
        // The comparison ignores case, which is right for names and addresses. A text record that differs in case is another answer.
        List<KeyValuePair<string, List<DnsComparisonEntry>>> answers = DnsPropagationAnalysis.CompareResults(results)
            .SelectMany(answer => recordType == DnsRecordType.TXT
                ? answer.Value.GroupBy(server => string.Join("\n", Sent(server)), StringComparer.Ordinal).Select(static group => new KeyValuePair<string, List<DnsComparisonEntry>>(group.Key, group.ToList()))
                : new[] { answer })
            .Concat(NoRecords(results))
            .OrderByDescending(static answer => answer.Value.Count).ThenBy(static answer => answer.Key, StringComparer.Ordinal).ToList();
        int answered = answers.Sum(static answer => answer.Value.Count);
        int silent = results.Count - answered;
        int same = answers.Count == 0 ? 0 : answers[0].Value.Count;
        // Agreement among a minority says little about the rest, so it must not read as a clean result.
        bool mostAnswered = answered * 2 > results.Count;
        string coverage = $"{ViewParts.Number(answered)} of {ViewParts.Plural(results.Count, "server")} answered";
        StatusKind status = answered == 0 ? StatusKind.Fail : answers.Count == 1 && mostAnswered ? StatusKind.Pass : StatusKind.Warn;
        var page = new Rows { Gap = 1 };
        page.Add(new HeaderBar(string.IsNullOrEmpty(domain) ? recordType.ToString() : $"{domain} {recordType}") { Subtitle = "DNS propagation", Detail = coverage });

        var agreement = new Rows { Gap = 1 };
        if (answered == 0 || mostAnswered) {
            // Rounded down, so 100 always means every server that answered.
            agreement.Add(ViewParts.Figure(ViewParts.Number(answered == 0 ? 0 : same * 100 / answered), status));
            agreement.Add(TextBlock.Plain(answered == 0 ? "No server answered."
                : answers.Count == 1 ? $"percent agreement: {coverage}, all the same." : $"percent of the servers that answered give the same answer; {coverage}."));
        } else {
            agreement.Add(ViewParts.Figure(ViewParts.Number(answered * 100 / results.Count), status));
            agreement.Add(TextBlock.Plain($"percent of the servers answered: only {coverage}, which is too few to judge the rest. "
                + (answers.Count == 1 ? "Those that did agree." : "Those that did gave different answers.")));
        }
        agreement.Add(ViewParts.Counts(
            ("Most common answer", same, ThemeToken.Pass),
            ("Another answer", answered - same, ThemeToken.Warn),
            ("No answer", silent, ThemeToken.Muted)));

        Dictionary<string, GeoLocationInfo> places = results.Where(static result => result.Geo != null).SelectMany(static result => result.Geo!)
            .GroupBy(static place => place.Key, StringComparer.OrdinalIgnoreCase).ToDictionary(static group => group.Key, static group => group.First().Value, StringComparer.OrdinalIgnoreCase);
        string Record(string record) => places.TryGetValue(record, out GeoLocationInfo? place) ? $"{record} ({place.Country}/{place.Region})" : record;

        string Original(DnsComparisonEntry server) {
            List<string> records = Sent(server);
            bool text = records.Exists(static record => record.IndexOfAny(new[] { ' ', ',' }) >= 0);
            return string.Join(text ? "\n" : ", ", records.Select(Record));
        }

        var list = new Rows { Gap = 1 };
        for (int index = 0; index < Math.Min(MaxAnswers, answers.Count); index++) {
            List<DnsComparisonEntry> servers = answers[index].Value;
            string records = Original(servers[0]);
            var names = servers.Take(MaxServers).Select(static server => server.Country is { } country ? $"{server.IPAddress} ({country.ToName()})" : server.IPAddress);
            string from = string.Join(", ", names) + (servers.Count > MaxServers ? $" and {ViewParts.Number(servers.Count - MaxServers)} more" : string.Empty);
            list.Add(new Columns { Gap = 1, CollapseBelow = 0 }
                .Add(new StatusSymbol(index == 0 ? StatusKind.Pass : StatusKind.Warn), LayoutSize.Fixed(1))
                .Add(new Rows(
                    TextBlock.FromMarkup($"[bold]{Markup.Escape(records.Length == 0 ? "(no records)" : records)}[/]"),
                    TextBlock.Plain($"{ViewParts.Plural(servers.Count, "server")}: {from}", ThemeToken.Muted)), LayoutSize.Fraction()));
        }
        ViewParts.AddMore(list, answers.Count - MaxAnswers);
        if (answers.Count > 1) {
            list.Add(TextBlock.Plain("Different answers are normal when a site is served from several places. After a change, they mean it is still spreading.", ThemeToken.Muted));
        }
        page.Add(ViewParts.Pair(new Panel(agreement, "Agreement"), new Panel(answers.Count == 0 ? TextBlock.Plain("None", ThemeToken.Muted) : list, "Answers"), 40));

        if (silent > 0) {
            var missing = new Rows();
            foreach (DnsPropagationResult result in results.Where(static result => !result.Answered).Take(MaxSilent)) {
                string place = result.Server.Country is { } country ? $"({country.ToName()}) " : string.Empty;
                missing.Add(ViewParts.Finding(StatusKind.Skip, result.Server.IPAddress.ToString(), place + (string.IsNullOrWhiteSpace(result.Error) ? "no records" : result.Error), string.Empty));
            }
            ViewParts.AddMore(missing, silent - MaxSilent);
            page.Add(new Panel(missing, "No answer from"));
        }

        IWidget? countries = Countries(results, answers.Count == 0 ? null : answers[0]);
        if (countries != null) {
            page.Add(new Panel(countries, "Agreement by country, percent"));
        }
        return page;
    }

    /// <summary>The servers that answered that there are no such records. That is an answer of its own, not silence.</summary>
    private static IEnumerable<KeyValuePair<string, List<DnsComparisonEntry>>> NoRecords(IEnumerable<DnsPropagationResult> results) {
        List<DnsComparisonEntry> servers = results.Where(static result => result.Answered && !result.Success).Select(static result => new DnsComparisonEntry {
            IPAddress = result.Server.IPAddress.ToString(), Country = result.Server.Country, Location = result.Server.Location
        }).ToList();
        if (servers.Count > 0) {
            yield return new KeyValuePair<string, List<DnsComparisonEntry>>(string.Empty, servers);
        }
    }

    /// <summary>How far each country agrees, lowest first; left out when there is only one country.</summary>
    private static IWidget? Countries(IEnumerable<DnsPropagationResult> results, KeyValuePair<string, List<DnsComparisonEntry>>? common) {
        var agreeing = new HashSet<string>(common?.Value.Select(static server => server.IPAddress) ?? Array.Empty<string>(), StringComparer.OrdinalIgnoreCase);
        var countries = results.Where(static result => result.Server.Country != null)
            .GroupBy(static result => result.Server.Country!.Value.ToName())
            .Select(group => (Name: group.Key, Total: group.Count(), Answered: group.Count(static result => result.Answered),
                Same: group.Count(result => result.Answered && agreeing.Contains(result.Server.IPAddress.ToString()))))
            .OrderBy(static country => country.Answered == 0 ? 2 : (double)country.Same / country.Answered)
            .ThenByDescending(static country => country.Total).ThenBy(static country => country.Name, StringComparer.Ordinal).ToList();
        if (countries.Count < 2) {
            return null;
        }
        var bars = new BarChart { Maximum = 100, Unit = "%" };
        foreach (var country in countries.Take(MaxCountries)) {
            string label = $"{country.Name}, {ViewParts.Plural(country.Total, "server")}";
            if (country.Answered == 0) {
                bars.Missing(label, "no answer");
                continue;
            }
            int percent = country.Same * 100 / country.Answered;
            bars.Add(RichText.Plain(label), percent, percent == 100 ? ThemeToken.Pass : ThemeToken.Warn);
        }
        var rows = new Rows(bars);
        ViewParts.AddMore(rows, countries.Count - MaxCountries);
        return rows;
    }
}
