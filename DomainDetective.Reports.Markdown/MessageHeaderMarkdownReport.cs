using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text;
using OfficeIMO;
using OfficeIMO.Markdown;

namespace DomainDetective.Reports.Markdown;

/// <summary>Markdown and self-contained HTML rendering of message evidence.</summary>
public static class MessageHeaderMarkdownReport {
    /// <summary>Writes message reports as Markdown, or as HTML using the shared document renderer.</summary>
    public static void Generate(string path, IReadOnlyList<MessageHeaderAnalysis> messages, bool html = false) {
        if (messages == null || messages.Count == 0) { throw new ArgumentException("No messages to report.", nameof(messages)); }
        GenerateEvidence(path, messages.Select(MessageEvidenceReport.FromMessage).ToArray(), html);
    }

    /// <summary>Writes projected message or standalone ARC evidence as Markdown or HTML.</summary>
    public static void GenerateEvidence(string path, IReadOnlyList<MessageEvidenceReport> messages, bool html = false) {
        if (messages == null || messages.Count == 0) { throw new ArgumentException("No messages to report.", nameof(messages)); }
        using var document = MarkdownDocument.Create();
        document.AddHeading("Email Message Analysis", 1);
        for (var i = 0; i < messages.Count; i++) {
            document.AddHeading("Message " + (i + 1), 2);
            var brief = messages[i].Brief;
            document.AddHeading("Executive brief", 3);
            document.AddParagraph(MarkdownReportText.Escape(brief.Summary));
            document.AddHeading("What the evidence establishes", 3);
            document.AddList(brief.Evidence.Select(MarkdownReportText.Escape).ToArray());
            document.AddHeading("Priority findings", 3);
            document.AddList(brief.Findings.Select(a => MarkdownReportText.Escape(MessageHeaderReport.VisibleText($"{a.Severity}: {a.Message} [{a.Code}]"))).ToArray());
            document.AddHeading("Recommended next steps", 3);
            foreach (var action in brief.Actions) {
                document.AddParagraph(MarkdownReportText.Escape(MessageHeaderReport.VisibleText(action.Title)));
                if (!string.IsNullOrWhiteSpace(action.Why)) { document.AddParagraph(MarkdownReportText.Escape(MessageHeaderReport.VisibleText(action.Why))); }
                if (!string.IsNullOrWhiteSpace(action.How)) { document.AddParagraph("Action: " + MarkdownReportText.Escape(MessageHeaderReport.VisibleText(action.How))); }
                if (!string.IsNullOrWhiteSpace(action.Verify)) { document.AddParagraph("Verify: " + MarkdownReportText.Escape(MessageHeaderReport.VisibleText(action.Verify))); }
            }
            if (brief.Actions.Count == 0) { document.AddParagraph("Retain the original MIME message and corroborate receiver claims before making a trust decision."); }
            document.AddHeading("Evidence appendix", 3);
            foreach (var section in messages[i].Sections.Where(section => section.Rows.Count > 0)) {
                document.AddHeading(section.Title, 3);
                document.AddTable(table => table.Headers(section.Columns.ToArray()).Rows(section.Rows.Select(row => (IReadOnlyList<string>)row.Select(MarkdownReportText.Escape).ToArray())));
            }
        }
        Directory.CreateDirectory(Path.GetDirectoryName(Path.GetFullPath(path)) ?? ".");
        if (html) {
            document.SaveAsHtml(path, new MarkdownHtmlExportOptions {
                DocumentOutput = {
                    Shell = OfficeHtmlShell.Document,
                    DefaultStyles = OfficeHtmlStyleDelivery.Inline
                },
                Style = OfficeHtmlStyle.GitHubLike,
                ThemeToggle = true
            });
        } else { File.WriteAllText(path, document.ToMarkdown(), Encoding.UTF8); }
    }

}
