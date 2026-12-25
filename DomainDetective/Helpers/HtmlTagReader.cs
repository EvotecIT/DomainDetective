using System;
using System.Collections.Generic;
using System.Net;
using System.Text;

namespace DomainDetective.Helpers;

/// <summary>A start tag found in an HTML document.</summary>
internal readonly struct HtmlTag {
    internal HtmlTag(string name, IReadOnlyDictionary<string, string> attributes, int contentStart, string? rawText) {
        Name = name;
        Attributes = attributes;
        ContentStart = contentStart;
        RawText = rawText;
    }

    /// <summary>Lower-case tag name.</summary>
    internal string Name { get; }

    /// <summary>Undecoded attribute values by case-insensitive name; the first of a repeated attribute wins.</summary>
    internal IReadOnlyDictionary<string, string> Attributes { get; }

    /// <summary>Index of the first character after the tag.</summary>
    internal int ContentStart { get; }

    /// <summary>Content of elements that cannot contain tags, such as title; null for other elements.</summary>
    internal string? RawText { get; }

    internal string Attribute(string name) => Attributes.TryGetValue(name, out var value) ? value : string.Empty;
}

/// <summary>
/// Reads the start tags of an untrusted HTML document. The document is read once from start to end, so the time
/// taken grows with its length whatever it contains. Comments and script or style text are not read as tags.
/// </summary>
internal static class HtmlTagReader {
    private static readonly HashSet<string> _rawTextElements = new(StringComparer.Ordinal) { "script", "style", "title", "textarea" };
    private static readonly string[] _hiddenElements = { "script", "style" };

    internal static IEnumerable<HtmlTag> Read(string html) {
        int position = 0;
        while (position < html.Length && (position = html.IndexOf('<', position)) >= 0) {
            if (string.CompareOrdinal(html, position, "<!--", 0, 4) == 0) {
                position = FindCommentEnd(html, position);
                if (position < 0) { yield break; }
                continue;
            }

            int nameStart = ++position;
            while (position < html.Length && IsNameCharacter(html[position])) { position++; }
            if (position == nameStart || !IsAsciiLetter(html[nameStart])) { continue; }
            string name = html.Substring(nameStart, position - nameStart).ToLowerInvariant();

            var attributes = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            if (!ReadAttributes(html, ref position, attributes)) { yield break; }

            int contentStart = position;
            string? rawText = null;
            if (_rawTextElements.Contains(name)) {
                int end = FindEndTag(html, name, position);
                if (end < 0) { yield break; }
                rawText = html.Substring(position, end - position);
                position = end + 2;
            }
            yield return new HtmlTag(name, attributes, contentStart, rawText);
        }
    }

    /// <summary>Returns the decoded text of the first title, or an empty string.</summary>
    internal static string ReadTitle(string html) {
        foreach (var tag in Read(html)) {
            if (tag.Name == "title") { return WebUtility.HtmlDecode(tag.RawText!).Trim(); }
        }
        return string.Empty;
    }

    /// <summary>Returns the decoded content of the meta tags by case-insensitive name; the first of a repeated name wins.</summary>
    internal static Dictionary<string, string> ReadMeta(string html) {
        var result = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (var tag in Read(html)) {
            string name = tag.Attribute("name").Trim();
            string content = tag.Attribute("content");
            if (tag.Name == "meta" && name.Length > 0 && content.Length > 0 && !result.ContainsKey(name)) {
                result.Add(name, WebUtility.HtmlDecode(content));
            }
        }
        return result;
    }

    /// <summary>
    /// Replaces the tags, scripts and styles of a document with spaces. Markup that is never closed stays in the text.
    /// </summary>
    internal static string ReadText(string html) {
        var text = new StringBuilder(html.Length);
        var unclosed = new HashSet<string>(StringComparer.Ordinal);
        int position = 0;
        while (position < html.Length) {
            int start = html.IndexOf('<', position);
            int end = start < 0 ? -1 : html.IndexOf('>', start);
            if (end < 0) { break; }
            text.Append(html, position, start - position).Append(' ');
            position = end + 1;
            foreach (string name in _hiddenElements) {
                if (string.Compare(html, start + 1, name, 0, name.Length, StringComparison.OrdinalIgnoreCase) != 0 ||
                    IsNameCharacter(html[start + 1 + name.Length]) || unclosed.Contains(name)) {
                    continue;
                }
                int endTag = FindEndTag(html, name, position);
                int close = endTag < 0 ? -1 : html.IndexOf('>', endTag);
                if (close < 0) {
                    unclosed.Add(name);
                } else {
                    position = close + 1;
                }
            }
        }
        return text.Append(html, position, html.Length - position).ToString();
    }

    /// <summary>
    /// Returns the index after the comment that starts at <paramref name="start"/>, or -1. Like browsers, it also
    /// ends a comment at "--!>" and treats "&lt;!-->" and "&lt;!--->" as empty comments.
    /// </summary>
    private static int FindCommentEnd(string html, int start) {
        // Starting at the opening dashes lets them close an empty comment.
        for (int dashes = start + 2; (dashes = html.IndexOf("--", dashes, StringComparison.Ordinal)) >= 0; dashes++) {
            int next = dashes + 2;
            if (next < html.Length && html[next] == '>') { return next + 1; }
            if (dashes >= start + 4 && next + 1 < html.Length && html[next] == '!' && html[next + 1] == '>') { return next + 2; }
        }
        return -1;
    }

    /// <summary>Finds the end tag of a raw text element, skipping longer names that only start the same way.</summary>
    private static int FindEndTag(string html, string name, int position) {
        string prefix = "</" + name;
        while ((position = html.IndexOf(prefix, position, StringComparison.OrdinalIgnoreCase)) >= 0) {
            int next = position + prefix.Length;
            if (next < html.Length && (EndsToken(html[next]) || html[next] == '/')) { return position; }
            position = next;
        }
        return -1;
    }

    /// <summary>Reads up to and including the closing bracket. Returns false when the document ends first.</summary>
    private static bool ReadAttributes(string html, ref int position, Dictionary<string, string> attributes) {
        while (true) {
            while (position < html.Length && (char.IsWhiteSpace(html[position]) || html[position] == '/')) { position++; }
            if (position >= html.Length) { return false; }
            if (html[position] == '>') { position++; return true; }

            int start = position++;
            while (position < html.Length && html[position] != '=' && !EndsToken(html[position]) && html[position] != '/') { position++; }
            string name = html.Substring(start, position - start);
            SkipWhitespace(html, ref position);
            string value = string.Empty;
            if (position < html.Length && html[position] == '=') {
                position++;
                SkipWhitespace(html, ref position);
                if (position >= html.Length) { return false; }
                char quote = html[position];
                if (quote == '"' || quote == '\'') {
                    int end = html.IndexOf(quote, position + 1);
                    if (end < 0) { return false; }
                    value = html.Substring(position + 1, end - position - 1);
                    position = end + 1;
                } else {
                    start = position;
                    while (position < html.Length && !EndsToken(html[position])) { position++; }
                    value = html.Substring(start, position - start);
                }
            }
            if (!attributes.ContainsKey(name)) { attributes.Add(name, value); }
        }
    }

    private static void SkipWhitespace(string html, ref int position) {
        while (position < html.Length && char.IsWhiteSpace(html[position])) { position++; }
    }

    private static bool EndsToken(char value) => value == '>' || char.IsWhiteSpace(value);
    private static bool IsAsciiLetter(char value) => value is >= 'a' and <= 'z' or >= 'A' and <= 'Z';
    private static bool IsNameCharacter(char value) => IsAsciiLetter(value) || value is >= '0' and <= '9' or '-' or ':';
}
