using System.Linq;
using DomainDetective.Reports;
using static DomainDetective.Reports.AssessmentReportWording;
using HtmlForgeX;

namespace DomainDetective.Reports.Html;

public static partial class AssessmentHtmlReport {
    private static void RenderChanges(AppPage page, DomainAssessmentReport report, AssessmentChanges changes, CheckIds ids) {
        page.Headline(ChangesVerdict(changes), headline =>
            headline.Summary = $"Compared with the result from {FormatTime(changes.PreviousGeneratedAtUtc)}.");
        page.Section("Changes", section => section.Queue(queue => {
            queue.EmptyText = "Nothing changed";
            queue.KeepOrder = true;
            foreach (CheckChange change in changes.Changes) {
                DomainAssessment domain = report.Domains.First(d => d.Domain == change.Domain);
                CheckAssessment check = domain.Checks.First(c => c.Key == change.Key);
                queue.Item(change.Title + ": " + change.Summary, item => {
                    item.Detail = string.Join(" · ", change.Details.Skip(1).Select(AssessmentComparer.Describe));
                    item.Tone = ChangeTone(change);
                    item.Status = ChangeLabel(change);
                    item.Badge = change.Domain;
                    item.BadgeTone = Tone.Muted;
                    item.Action = new NextStep { Label = "Open check", Target = "#" + ids.Check(domain, check) };
                });
            }
        }));
        string[] notes = ChangesNotCompared(changes).ToArray();
        if (notes.Length > 0) {
            page.Section("Not compared", section => {
                foreach (string note in notes) {
                    section.Text(note);
                }
            });
        }
    }

    private static Tone ChangeTone(CheckChange change) => change.Direction switch {
        ChangeDirection.Worse => change.Importance == ChangeImportance.High ? Tone.Danger : Tone.Warning,
        ChangeDirection.Better => Tone.Success,
        _ => Tone.Muted
    };
}
