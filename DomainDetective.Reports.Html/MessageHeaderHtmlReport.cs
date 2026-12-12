using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using HtmlForgeX;

namespace DomainDetective.Reports.Html;

/// <summary>Offline HTML message report composed from typed HtmlForgeX components.</summary>
public static class MessageHeaderHtmlReport {
    /// <summary>Writes all message evidence without fetching or executing header-supplied resources.</summary>
    public static void Generate(string path, IReadOnlyList<MessageHeaderAnalysis> messages, bool openInBrowser = false) {
        if (messages == null || messages.Count == 0) { throw new ArgumentException("No messages to report.", nameof(messages)); }
        GenerateEvidence(path, messages.Select(MessageEvidenceReport.FromMessage).ToArray(), openInBrowser);
    }

    /// <summary>Writes projected message or standalone ARC evidence without acquiring remote resources.</summary>
    public static void GenerateEvidence(string path, IReadOnlyList<MessageEvidenceReport> messages, bool openInBrowser = false) {
        if (messages == null || messages.Count == 0) { throw new ArgumentException("No messages to report.", nameof(messages)); }
        Directory.CreateDirectory(Path.GetDirectoryName(Path.GetFullPath(path)) ?? ".");
        var page = new Page("Email Message Analysis") { Theme = new Theme { Mode = ThemeMode.Auto } };
        if (messages.Count == 1) {
            RenderMessage(page, messages[0]);
        } else {
            page.Tabs(tabs => {
                tabs.Id = "messages";
                for (int i = 0; i < messages.Count; i++) {
                    MessageEvidenceReport message = messages[i];
                    string number = (i + 1).ToString(CultureInfo.InvariantCulture);
                    tabs.Tab("Message " + number, tab => {
                        tab.Id = "message-" + number;
                        if (message.Brief.Findings.Count > 0) tab.Badge = message.Brief.Findings.Count.ToString(CultureInfo.InvariantCulture);
                        RenderMessage(tab, message);
                    });
                }
            });
        }
        if (openInBrowser) page.Open(path);
        else page.Save(path);
    }

    private static void RenderMessage(Content content, MessageEvidenceReport message) {
        var brief = message.Brief;
        content.Headline(brief.Summary);
        if (brief.Findings.Count > 0) {
            content.Section("Priority findings", section => section.StatusList(list => {
                foreach (var finding in brief.Findings) {
                    list.Status(MessageHeaderReport.VisibleText(finding.Message), finding.Severity.ToString(), status => {
                        status.Tone = finding.Severity switch {
                            AssessmentSeverity.Error => Tone.Danger,
                            AssessmentSeverity.Warning => Tone.Warning,
                            _ => Tone.Info
                        };
                        status.Detail = finding.Code;
                    });
                }
            }));
        }
        content.Section("Recommended next steps", section => {
            if (brief.Actions.Count == 0) {
                section.Text("Retain the original MIME message and corroborate receiver claims before making a trust decision.");
                return;
            }
            section.Columns(columns => {
                foreach (var action in brief.Actions) {
                    columns.Card(MessageHeaderReport.VisibleText(action.Title), card => {
                        card.Span = brief.Actions.Count == 1 ? 12 : 6;
                        if (!string.IsNullOrWhiteSpace(action.Why)) { card.Text(MessageHeaderReport.VisibleText(action.Why)); }
                        if (!string.IsNullOrWhiteSpace(action.How)) { card.Text("Action: " + MessageHeaderReport.VisibleText(action.How)); }
                        if (!string.IsNullOrWhiteSpace(action.Verify)) { card.Text("Verify: " + MessageHeaderReport.VisibleText(action.Verify), text => text.Tone = Tone.Muted); }
                    });
                }
            });
        });
        content.Section("What the evidence establishes", section => {
            foreach (var line in brief.Evidence) { section.Text(line); }
        });
        content.Section("Evidence appendix", section => {
            foreach (var part in message.Sections.Where(static part => part.Rows.Count > 0)) {
                section.Section(part.Title, block => block.Table(part.Rows, table => {
                    table.Label = part.Title;
                    for (int i = 0; i < part.Columns.Count; i++) {
                        int index = i;
                        table.Column(part.Columns[index], row => index < row.Count ? row[index] : null);
                    }
                }));
            }
        });
    }
}
