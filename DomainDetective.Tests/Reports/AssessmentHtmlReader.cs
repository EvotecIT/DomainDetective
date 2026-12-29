using System.Collections.Generic;
using System.Linq;
using AngleSharp.Dom;
using AngleSharp.Html.Parser;
using DomainDetective.Reports;
using DomainDetective.Reports.Html;

namespace DomainDetective.Tests.Reports;

/// <summary>Reads a rendered HTML assessment the way a reader does: by label, with the tone each value is shown in.</summary>
internal sealed class AssessmentHtmlReader {
    internal AssessmentHtmlReader(DomainAssessmentReport report) : this(AssessmentHtmlReport.Render(report)) { }

    internal AssessmentHtmlReader(string html) => Document = new HtmlParser().ParseDocument(HtmlForgeX.ReportMarkup.Expand(html));

    internal IDocument Document { get; }

    /// <summary>The tiles with this label: value, tone and note.</summary>
    internal IReadOnlyList<(string Value, string? Tone, string Note)> Tiles(string label, string? section = null) =>
        (section == null ? Document.DocumentElement : Document.GetElementById(section)!).QuerySelectorAll(".hfx-kpi")
            .Where(tile => Text(tile.QuerySelector(".hfx-kpi-label")) == label)
            .Select(static tile => (Text(tile.QuerySelector("strong")), tile.GetAttribute("data-tone"), Text(tile.QuerySelector(".hfx-kpi-notes"))))
            .ToList();

    /// <summary>The single control with this name on the summary page: a tile across domains, a row in its area's card for one domain.</summary>
    internal (string Value, string? Tone, string Note) Control(string name) =>
        Tiles(name, "dd-summary-controls").Concat(Document.GetElementById("dd-summary-controls")!.QuerySelectorAll("li")
            .Where(row => Text(row.QuerySelector("a")) == name)
            .Select(static row => (Text(row.QuerySelector(".hfx-badge")), row.GetAttribute("data-tone"), Text(row.QuerySelector("small"))))).Single();

    /// <summary>An area row on the summary page: its sentence, and the tones its bar is drawn in.</summary>
    internal (string Detail, string?[] Tones) Area(string name) {
        IElement row = Document.QuerySelectorAll(".hfx-distribution li").Single(item => Text(item.QuerySelector(".hfx-distribution-label")) == name);
        return (Text(row.QuerySelector(".hfx-distribution-detail")), row.QuerySelectorAll("rect").Select(static part => part.GetAttribute("data-tone")).ToArray());
    }

    /// <summary>The tone and text of a labelled fact.</summary>
    internal (string Value, string? Tone) Fact(string label) {
        IElement fact = Document.QuerySelectorAll(".hfx-facts dt").First(name => Text(name) == label).ParentElement!;
        return (Text(fact.QuerySelector("dd")), fact.GetAttribute("data-tone"));
    }

    private static string Text(IElement? element) => element == null ? string.Empty : string.Join(" ", element.TextContent.Split((char[]?)null, System.StringSplitOptions.RemoveEmptyEntries));
}
