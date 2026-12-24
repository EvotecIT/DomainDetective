using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using ConsoleMonster.Layout;
using ConsoleMonster.Styling;
using ConsoleMonster.Text;
using ConsoleMonster.Widgets;

namespace DomainDetective.Reports.Console;

/// <summary>Pieces every terminal view shares, so they look like one product.</summary>
internal static class ViewParts {
    // Below this width panels stack, so names and values are not cut short.
    internal const int SideBySide = 118;

    /// <summary>A large figure in the color of its status.</summary>
    internal static Logo Figure(string text, StatusKind status) {
        Color color = status switch {
            StatusKind.Fail => Color.FromRgb(248, 113, 113),
            StatusKind.Warn => Color.FromRgb(251, 191, 36),
            StatusKind.Pass => Color.FromRgb(74, 222, 128),
            _ => Color.FromRgb(96, 165, 250)
        };
        return new Logo(text) { StartColor = color, EndColor = color };
    }

    /// <summary>A bar of counts with a legend. Empty counts are left out.</summary>
    internal static StackedBar Counts(params (string Label, int Count, ThemeToken Role)[] counts) {
        var bar = new StackedBar { ShowTotal = false, ColorPassing = true, MaxLegendColumns = 1 };
        foreach ((string label, int count, ThemeToken role) in counts.Where(static item => item.Count > 0)) {
            bar.Add(label, count, role);
        }
        return bar;
    }

    /// <summary>The largest counts as bars, and how many were left out.</summary>
    internal static IWidget Top(IEnumerable<KeyValuePair<string, int>> counts, int maximum, ThemeToken role = ThemeToken.Series1) {
        List<KeyValuePair<string, int>> ordered = counts.Where(static item => item.Value > 0)
            .OrderByDescending(static item => item.Value).ThenBy(static item => item.Key, StringComparer.OrdinalIgnoreCase).ToList();
        if (ordered.Count == 0) {
            return TextBlock.Plain("None", ThemeToken.Muted);
        }
        var bars = new BarChart();
        foreach (KeyValuePair<string, int> item in ordered.Take(maximum)) {
            bars.Add(RichText.Plain(string.IsNullOrWhiteSpace(item.Key) ? "(unknown)" : item.Key), item.Value, role);
        }
        var rows = new Rows(bars);
        AddMore(rows, ordered.Count - maximum);
        return rows;
    }

    /// <summary>A status mark, a bold title with a quiet note, and the detail under it.</summary>
    internal static Columns Finding(StatusKind status, string title, string note, string text) {
        var lines = new Rows(TextBlock.FromMarkup($"[bold]{Markup.Escape(title)}[/] [muted]{Markup.Escape(note)}[/]"));
        if (text.Length > 0) {
            lines.Add(TextBlock.Plain(text));
        }
        return new Columns { Gap = 1, CollapseBelow = 0 }
            .Add(new StatusSymbol(status), LayoutSize.Fixed(1))
            .Add(lines, LayoutSize.Fraction());
    }

    /// <summary>Says how many rows are not shown.</summary>
    internal static void AddMore(Rows rows, int count) {
        if (count > 0) {
            rows.Add(TextBlock.Plain($"and {Number(count)} more", ThemeToken.Muted));
        }
    }

    /// <summary>Ends a list: how many rows are missing, or why there are none.</summary>
    internal static void End(Rows rows, int listed, int hidden, string none) {
        if (listed > 0) {
            AddMore(rows, hidden);
        } else {
            rows.Add(TextBlock.Plain(hidden > 0 ? $"{Number(hidden)} not listed because of the row limit." : none, ThemeToken.Muted));
        }
    }

    /// <summary>Names and values, without the ones that are empty.</summary>
    internal static KeyValueList Details(params (string Label, string? Value)[] values) {
        var details = new KeyValueList();
        foreach ((string label, string? value) in values.Where(static item => !string.IsNullOrWhiteSpace(item.Value))) {
            details.Value(label, value!);
        }
        return details;
    }

    /// <summary>Two panels beside each other, stacked when the terminal is narrow.</summary>
    internal static Columns Pair(IWidget first, IWidget second, int? firstWidth = null) =>
        new Columns { Gap = 1, CollapseBelow = SideBySide }
            .Add(first, firstWidth is int width ? LayoutSize.Fixed(width) : LayoutSize.Fraction())
            .Add(second, LayoutSize.Fraction());

    internal static string Date(DateTimeOffset? time) => time?.UtcDateTime.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture) ?? "-";

    internal static string Time(DateTimeOffset? time) => time?.UtcDateTime.ToString("yyyy-MM-dd HH:mm", CultureInfo.InvariantCulture) ?? "-";

    internal static string Number(int value) => value.ToString(CultureInfo.InvariantCulture);

    internal static string Plural(int count, string noun) => $"{Number(count)} {noun}{(count == 1 ? string.Empty : "s")}";
}
