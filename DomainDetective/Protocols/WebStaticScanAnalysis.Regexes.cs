using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.RegularExpressions;
using DomainDetective.Helpers;

namespace DomainDetective;

/// <summary>
/// Regex helpers used by discovery and CSS processing, split for maintainability.
/// </summary>
public partial class WebStaticScanAnalysis
{
    private static readonly Regex _attrRegex = new(@"(?i)(?:src|href)\s*=\s*""([^""]+)""|(?:src|href)\s*=\s*'([^']+)'", RegexOptions.Compiled);
    private static readonly Regex _cssUrlRegex = new(@"(?i)url\((?:""([^""]+)""|'([^']+)'|([^)]{1,2048}))\)", RegexOptions.Compiled);
    private static readonly Regex _cssImportRegex = new(@"(?i)@import\s+(?:url\(([^)]{1,2048})\)|""([^""]+)""|'([^']+)')", RegexOptions.Compiled);
    private static readonly string[] _resourceTags = new[] { "script", "img", "link", "iframe", "source" };
    private static readonly HashSet<string> _linkHintTypes = new(StringComparer.OrdinalIgnoreCase) { "preconnect", "dns-prefetch", "preload", "prefetch" };
    private static readonly TimeSpan _ruleMatchTimeout = TimeSpan.FromSeconds(1); // rule files bring their own patterns

    private static IEnumerable<string> ReadAnchorTargets(string html) =>
        HtmlTagReader.Read(html).Where(static tag => tag.Name == "a")
            .Select(static tag => System.Net.WebUtility.HtmlDecode(tag.Attribute("href")).Trim())
            .Where(static target => target.Length > 0);
}
