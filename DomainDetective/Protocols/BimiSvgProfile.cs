using System;
using System.Collections.Generic;
using System.Linq;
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
        if (root.Elements().Count(static element => element.Name.LocalName == "title" && element.Value.Trim().Length > 0) != 1) {
            problems.Add("a title is required");
        }
        if (root.Attribute("x") != null || root.Attribute("y") != null) {
            problems.Add("x and y are not allowed on the svg element");
        }
        string[] forbidden = root.Descendants().Select(static element => element.Name.LocalName).Where(Forbidden.Contains).Distinct().OrderBy(static name => name, StringComparer.Ordinal).ToArray();
        if (forbidden.Length > 0) {
            problems.Add($"not allowed: {string.Join(", ", forbidden)}");
        }
        if (root.Descendants().Attributes().Any(static attribute => attribute.Name.LocalName == "href" && !attribute.Value.TrimStart().StartsWith("#", StringComparison.Ordinal))) {
            problems.Add("links to anything outside the file are not allowed");
        }
        return problems;
    }
}
