using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.RegularExpressions;
using System.Xml.Linq;

namespace DomainDetective;

/// <summary>
/// Checks a logo against the SVG Tiny Portable/Secure profile (draft-svg-tiny-ps-abrotman), which mailbox providers require
/// for BIMI.
/// </summary>
internal static class BimiSvgProfile {
    private const string SvgNamespace = "http://www.w3.org/2000/svg";

    private static readonly HashSet<string> Forbidden = new(StringComparer.Ordinal) {
        "a", "animate", "animateColor", "animateMotion", "animateTransform", "animation", "audio", "discard", "handler", "image", "listener", "script", "set", "switch", "video"
    };

    // The only value the profile allows for each of these, where they are present.
    private static readonly Dictionary<string, string> RestrictedValues = new(StringComparer.Ordinal) {
        ["zoomAndPan"] = "disable", ["externalResourcesRequired"] = "false", ["focusable"] = "false", ["snapshotTime"] = "none",
        ["playbackOrder"] = "all", ["timelineBegin"] = "onLoad", ["editable"] = "none"
    };

    // url(...) in a paint or style value that points anywhere but into the file itself. The atomic groups keep long
    // runs of spaces cheap: a logo comes from the checked domain.
    private static readonly Regex ExternalReference = new(@"url\((?>\s*)(?>[""']?)(?>\s*)(?![""'\s#])", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);

    internal static IReadOnlyList<string> FindProblems(XDocument document) {
        var problems = new List<string>();
        if (document.Root is not { } root) {
            return problems;
        }
        if (root.Name.NamespaceName != SvgNamespace) {
            problems.Add($"xmlns must be \"{SvgNamespace}\"");
        }
        if (root.Attribute("version")?.Value != "1.2") {
            problems.Add("version must be \"1.2\"");
        }
        if (root.Attribute("baseProfile")?.Value != "tiny-ps") {
            problems.Add("baseProfile must be \"tiny-ps\"");
        }
        XElement[] titles = root.Elements().Where(static element => element.Name.LocalName == "title").ToArray();
        if (titles.Length != 1 || titles[0].Value.Trim().Length == 0) {
            problems.Add("exactly one title with text is required");
        }
        if (root.Attribute("x") != null || root.Attribute("y") != null) {
            problems.Add("x and y are not allowed on the svg element");
        }
        string[] forbidden = root.Descendants().Select(static element => element.Name.LocalName).Where(Forbidden.Contains).Distinct().OrderBy(static name => name, StringComparer.Ordinal).ToArray();
        if (forbidden.Length > 0) {
            problems.Add($"not allowed: {string.Join(", ", forbidden)}");
        }
        string[] handlers = root.DescendantsAndSelf().Attributes().Where(static attribute => attribute.Name.NamespaceName.Length == 0).Select(static attribute => attribute.Name.LocalName)
            .Where(static name => name.StartsWith("on", StringComparison.OrdinalIgnoreCase)).Distinct().OrderBy(static name => name, StringComparer.Ordinal).ToArray();
        if (handlers.Length > 0) {
            problems.Add($"scripts are not allowed: {string.Join(", ", handlers)}");
        }
        problems.AddRange(root.DescendantsAndSelf().Attributes()
            .Where(static attribute => attribute.Name.NamespaceName.Length == 0 && RestrictedValues.TryGetValue(attribute.Name.LocalName, out string? allowed) && attribute.Value != allowed)
            .Select(static attribute => $"{attribute.Name.LocalName} must be \"{RestrictedValues[attribute.Name.LocalName]}\"").Distinct());
        if (root.DescendantsAndSelf().Attributes().Any(static attribute => attribute.Name.LocalName == "href"
                ? !attribute.Value.TrimStart().StartsWith("#", StringComparison.Ordinal) : ExternalReference.IsMatch(attribute.Value))
            || root.Descendants().Any(static element => element.Name.LocalName == "style" && (ExternalReference.IsMatch(element.Value) || element.Value.IndexOf("@import", StringComparison.OrdinalIgnoreCase) >= 0))) {
            problems.Add("links to anything outside the file are not allowed");
        }
        return problems;
    }
}
