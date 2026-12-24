using System.Collections;
using System.Globalization;
using ConsoleMonster.Data;
using DomainDetective.Helpers;

namespace DomainDetective.CLI;

internal static partial class CliHelpers {
    private static readonly IdnMapping Idn = new();

    /// <summary>The ASCII form of a domain, or the text as given when it is not a valid name.</summary>
    internal static string ToAscii(string? domain) {
        if (string.IsNullOrWhiteSpace(domain)) {
            return domain ?? string.Empty;
        }
        try {
            return DomainHelper.ValidateIdn(domain);
        } catch (ArgumentException) {
            return domain;
        }
    }

    /// <summary>Shows every property of an analysis: values, nested objects and lists.</summary>
    /// <param name="title">Panel title.</param>
    /// <param name="data">Object, list or dictionary to display.</param>
    /// <param name="unicode">Shows internationalized names in Unicode rather than punycode.</param>
    public static void ShowPropertiesTable(string title, object data, bool unicode = false) {
        var options = new InspectorOptions { MaxDepth = 3, MaxItems = 200, TimeBudget = TimeSpan.Zero };
        if (unicode) {
            options.Unwrap = static value => value is string text ? ToUnicode(text) : value;
        }
        var content = new Rows { Gap = 1 };
        // Results kept in a list or by server are one view each, so equal property names stay apart.
        switch (data) {
            case IDictionary dictionary:
                foreach (DictionaryEntry entry in dictionary) {
                    if (entry.Value != null) {
                        content.Add(new InspectorView(entry.Value, options, Markup.Escape(entry.Key.ToString() ?? string.Empty)));
                    }
                }
                break;
            case IList { Count: > 0 } list when list[0] is not (string or ValueType):
                foreach (object? item in list) {
                    content.Add(new InspectorView(item, options) { ShowHeader = false });
                }
                break;
            default:
                content.Add(new InspectorView(data, options) { ShowHeader = false });
                break;
        }
        Terminal.Write(new Panel(content, Markup.Escape(title)));
    }

    internal static string ToUnicode(string text) {
        if (!text.Contains("xn--", StringComparison.OrdinalIgnoreCase)) {
            return text;
        }
        try {
            return Idn.GetUnicode(text);
        } catch (ArgumentException) {
            return text;
        }
    }
}
