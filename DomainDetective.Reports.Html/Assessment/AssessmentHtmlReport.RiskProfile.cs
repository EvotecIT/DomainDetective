using System;
using System.Collections.Generic;
using System.Linq;
using DomainDetective.Profiles;
using DomainDetective.Reports;
using static DomainDetective.Reports.AssessmentReportWording;
using HtmlForgeX;

namespace DomainDetective.Reports.Html;

/// <summary>
/// The risk profile: a verdict in a word with its reason, how much evidence was seen, the configuration grade, what
/// moved the score, what to watch, the facts grouped by subject, and what would let the report see more.
/// </summary>
public static partial class AssessmentHtmlReport {
    private static void RenderRiskProfile(AppPage page, DomainAssessment domain, CheckIds ids) {
        DomainRiskProfile? profile = domain.RiskProfile;
        if (profile == null) return;
        string? Link(string? key) {
            CheckAssessment? check = key == null ? null : domain.Checks.FirstOrDefault(c => c.Key == key);
            return check == null ? null : "#" + ids.Check(domain, check);
        }

        page.Section(RiskTitle(domain.Domain), section => {
            section.Id = ids.Domain(domain) + "-risk";
            section.Icon = Icons.Shield;
            section.KpiStrip(kpis => {
                kpis.Kpi("Risk", RiskWord(profile), kpi => {
                    kpi.Lead = true;
                    kpi.Tone = RiskTone(profile);
                    kpi.Detail = RiskReason(profile);
                });
                // How much was seen is the evidence score; the single-source cap and corroboration change confidence, not coverage.
                kpis.Kpi("Evidence seen", EvidenceSeen(profile), kpi => kpi.Detail =
                    ConfidenceLabel(profile.Confidence) + " confidence" + (profile.RestsOn != null ? ", rests on " + profile.RestsOn : string.Empty));
                if (domain.Score.HasValue) {
                    kpis.Kpi("Configuration", domain.Grade + " · " + N(domain.Score.Value), kpi => {
                        kpi.Tone = ScoreTone(domain.Score);
                        kpi.Detail = domain.Coverage is < 0.995 ? CoveragePercent(domain.Coverage) + " of scored check weight judged" : "every scored check judged";
                    });
                }
            });

            List<RiskSignal> risks = profile.Signals.Where(static s => s.Points > 0).ToList();
            List<RiskSignal> trust = TrustSignals(profile).ToList();
            if (risks.Count + trust.Count + profile.Watch.Count > 0) {
                section.Section("What moved the score", part => part.StatusList(list => {
                    foreach (RiskSignal signal in risks) {
                        list.Status(signal.Reason, Points(signal.Points), status => {
                            status.Tone = signal.Decisive || signal.Points >= 20 ? Tone.Danger : Tone.Warning;
                            status.Detail = SignalSource(signal);
                            status.Target = Link(signal.CheckKey);
                        });
                    }
                    foreach (string watch in profile.Watch) {
                        list.Status(Capitalize(watch), "Watch", status => {
                            status.Tone = Tone.Warning;
                            status.Target = Link("typosquatting");
                        });
                    }
                    foreach (RiskSignal signal in trust) {
                        list.Status(signal.Reason, Points(signal.Points), status => {
                            status.Tone = Tone.Success;
                            status.Detail = SignalSource(signal);
                            status.Target = Link(signal.CheckKey);
                        });
                    }
                }));
            }

            // Facts, grouped so the eye can scan them, then where the evidence came from.
            var groups = profile.Facets.SelectMany(static f => f.Facts.Select(fact => (Block: FactBlock(f.Kind), Fact: fact)))
                .GroupBy(static x => x.Block).ToDictionary(static g => g.Key, static g => g.Select(static x => x.Fact).ToList());
            List<string> blocks = FactBlocks.Where(groups.ContainsKey).ToList();
            section.Columns(columns => {
                columns.EqualHeights = true;
                foreach (string block in blocks) {
                    List<ProfileFact> items = groups[block];
                    columns.Card(block, card => {
                        card.Span = 12 / Math.Min(4, blocks.Count);
                        card.Facts(facts => {
                            foreach (ProfileFact item in items) {
                                facts.Fact(item.Label, item.Value, fact => {
                                    if (!string.IsNullOrWhiteSpace(item.Note)) fact.Detail = item.Note;
                                });
                            }
                        });
                    });
                }
            });
            section.Section("Where the evidence came from", part => part.Table(profile.Facets, table => {
                table.Label = "Where the evidence came from";
                table.Column("Evidence", static facet => FacetLabel(facet.Kind));
                table.Column("Seen", static facet => Capitalize(FacetState(facet)), c => c.CellTone = static facet => FacetState(facet) switch {
                    "seen" => Tone.Success,
                    "partly seen" => Tone.Info,
                    _ => Tone.Muted
                });
                table.Column("Detail", static facet => FacetEvidence(facet));
            }));

            List<EvidenceGap> gaps = TopGaps(profile).ToList();
            if (gaps.Count == 0) return;
            section.Section("To see more", part => {
                foreach (EvidenceGap gap in gaps) part.Text(GapLine(gap));
            });
        });
    }

    private static string EvidenceSeen(DomainRiskProfile profile) =>
        N((int)Math.Round(profile.EvidenceScore * 100, MidpointRounding.AwayFromZero)) + "%";

    /// <summary>Several domains: one row per domain with a risk profile, riskiest first.</summary>
    private static void RenderRiskByDomain(AppPage page, DomainAssessmentReport report, CheckIds ids) {
        List<DomainAssessment> profiled = RiskOrder(report).ToList();
        if (profiled.Count == 0) return;
        page.Section("Risk by domain", section => {
            section.Text("Riskiest first. Risk comes from registration, reputation, certificates, DNS and hosting; configuration is graded separately.", Quiet);
            section.Table(profiled, table => {
                table.Label = "Risk by domain";
                table.Column("Domain", static d => d.Domain, c => c.CellTarget = d => "#" + ids.Domain(d));
                table.Column("Risk", static d => RiskWord(d.RiskProfile!), c => c.CellTone = static d => RiskTone(d.RiskProfile!));
                table.Column("Why", static d => RiskReason(d.RiskProfile!));
                table.Column("Evidence seen", static d => EvidenceSeen(d.RiskProfile!));
                table.Column("Configuration", static d => d.Score.HasValue ? d.Grade : "Not judged", c => c.CellTone = static d => ScoreTone(d.Score));
            });
        });
    }

    private static Tone RiskTone(DomainRiskProfile profile) => !profile.Rated ? Tone.Muted : profile.RiskLevel switch {
        DomainRiskLevel.Critical => Tone.Danger,
        DomainRiskLevel.High => Tone.Danger,
        DomainRiskLevel.Medium => Tone.Warning,
        DomainRiskLevel.Low => Tone.Warning,
        _ => profile.Watch.Count > 0 ? Tone.Warning : profile.Confidence == EvidenceConfidence.High ? Tone.Success : Tone.Muted
    };
}
