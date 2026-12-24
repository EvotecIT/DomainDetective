using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.RegularExpressions;

namespace DomainDetective.Reports;

/// <summary>
/// Compares two assessments of the same domains, for example last week's stored JSON and today's result. Missing evidence is
/// never reported as a fixed problem or a removed record.
/// </summary>
public static class AssessmentComparer {
    // A change here moves control of the domain, its mail or its certificates, also when the new value is perfectly valid.
    private static readonly HashSet<HealthCheckType> ControlChecks = new() {
        HealthCheckType.NS, HealthCheckType.DELEGATION, HealthCheckType.MX, HealthCheckType.DNSSEC, HealthCheckType.CAA,
        HealthCheckType.SPF, HealthCheckType.DKIM, HealthCheckType.DMARC, HealthCheckType.DANE, HealthCheckType.MTASTS, HealthCheckType.RDAP
    };

    private static readonly Regex DayCount = new(@"^-?\d+ days?$", RegexOptions.CultureInvariant);

    /// <summary>Compares two assessments.</summary>
    /// <param name="previous">Earlier assessment.</param>
    /// <param name="current">Later assessment.</param>
    /// <returns>The changes, most important first.</returns>
    public static AssessmentChanges Compare(DomainAssessmentReport previous, DomainAssessmentReport current) {
        if (previous == null) { throw new ArgumentNullException(nameof(previous)); }
        if (current == null) { throw new ArgumentNullException(nameof(current)); }
        Dictionary<string, DomainAssessment> before = ByDomain(previous);
        Dictionary<string, DomainAssessment> after = ByDomain(current);
        var result = new AssessmentChanges {
            PreviousGeneratedAtUtc = previous.GeneratedAtUtc,
            CurrentGeneratedAtUtc = current.GeneratedAtUtc,
            AddedDomains = after.Keys.Where(name => !before.ContainsKey(name)).ToList(),
            RemovedDomains = before.Keys.Where(name => !after.ContainsKey(name)).ToList()
        };
        var changes = new List<CheckChange>();
        foreach (KeyValuePair<string, DomainAssessment> pair in after) {
            if (!before.TryGetValue(pair.Key, out DomainAssessment? earlier)) {
                continue;
            }
            DomainAssessment later = pair.Value;
            Dictionary<string, CheckAssessment> earlierChecks = ByKey(earlier);
            Dictionary<string, CheckAssessment> laterChecks = ByKey(later);
            result.Domains.Add(new DomainScoreChange {
                Domain = later.Domain,
                PreviousScore = earlier.Score,
                CurrentScore = later.Score,
                PreviousGrade = earlier.Grade,
                CurrentGrade = later.Grade,
                NotCompared = earlierChecks.Keys.Where(key => !laterChecks.ContainsKey(key))
                    .Concat(laterChecks.Keys.Where(key => !earlierChecks.ContainsKey(key))).ToList()
            });
            foreach (CheckAssessment check in later.Checks) {
                if (earlierChecks.TryGetValue(check.Key, out CheckAssessment? old) && CompareCheck(old, check) is { } change) {
                    change.Domain = later.Domain;
                    changes.Add(change);
                }
            }
        }
        result.Changes = changes.OrderBy(static change => Rank(change)).ToList();
        return result;
    }

    /// <summary>Compares two results of one check, for tools that store each check on its own.</summary>
    /// <param name="previous">Earlier result.</param>
    /// <param name="current">Later result of the same check.</param>
    /// <returns>The change, or null when nothing meaningful changed. <see cref="CheckChange.Domain"/> is left empty.</returns>
    public static CheckChange? CompareCheck(CheckAssessment previous, CheckAssessment current) {
        if (previous == null) { throw new ArgumentNullException(nameof(previous)); }
        if (current == null) { throw new ArgumentNullException(nameof(current)); }
        if (!string.Equals(previous.Key, current.Key, StringComparison.OrdinalIgnoreCase)) {
            throw new ArgumentException($"Results of different checks cannot be compared: {previous.Key} and {current.Key}.", nameof(current));
        }
        bool before = IsComplete(previous);
        bool after = IsComplete(current);
        if (!before && !after) {
            return null;
        }
        var change = new CheckChange {
            Key = current.Key,
            Check = current.Check,
            Title = current.Title,
            Area = current.Area,
            PreviousOutcome = previous.Outcome,
            CurrentOutcome = current.Outcome
        };
        if (!after) {
            change.Direction = ChangeDirection.Unknown;
            change.Importance = current.Scored ? ChangeImportance.Medium : ChangeImportance.Low;
            change.Summary = "Could not be checked this time";
            return change;
        }
        if (!before) {
            // The problems found now may be old ones, so they are listed without calling the domain worse.
            foreach (CheckFinding finding in Problems(current)) {
                change.Details.Add(Finding(ChangeKind.FindingAdded, finding, ChangeDirection.Unknown, ImportanceOf(finding.Severity)));
            }
            change.Direction = ChangeDirection.Unknown;
            change.Importance = Highest(change.Details);
            change.Summary = change.Details.Count == 0 ? "Checked again, no problems found"
                : $"Checked again: {change.Details.OrderByDescending(static detail => detail.Importance).First().Label}";
            return change;
        }

        bool control = current.Check is { } kind && ControlChecks.Contains(kind);
        AddMetrics(change.Details, previous, current, control);
        AddFindings(change.Details, previous, current);
        AddEvidence(change.Details, previous, current, control);
        if (change.Details.Count == 0) {
            return null;
        }
        change.Details = change.Details.OrderBy(static detail => Rank(detail.Direction, detail.Importance)).ToList();
        change.Importance = Highest(change.Details);
        change.Direction = Overall(change);
        ChangeDetail first = change.Details[0];
        change.Summary = Describe(first) + (change.Details.Count > 1 ? $" (and {change.Details.Count - 1} more)" : string.Empty);
        return change;
    }

    /// <summary>Describes a difference in one line, for example "Policy: reject → none".</summary>
    /// <param name="detail">Difference to describe.</param>
    public static string Describe(ChangeDetail detail) {
        if (detail == null) { throw new ArgumentNullException(nameof(detail)); }
        string target = string.IsNullOrWhiteSpace(detail.Target) ? string.Empty : $" ({detail.Target})";
        return detail.Kind switch {
            ChangeKind.FindingAdded => $"New: {detail.Label}{target}",
            ChangeKind.FindingResolved => $"Resolved: {detail.Label}{target}",
            _ when detail.Previous == null => $"{detail.Label}{target}: added {detail.Current}",
            _ when detail.Current == null => $"{detail.Label}{target}: removed {detail.Previous}",
            _ => $"{detail.Label}{target}: {detail.Previous} → {detail.Current}"
        };
    }

    private static void AddMetrics(List<ChangeDetail> details, CheckAssessment previous, CheckAssessment current, bool control) {
        Dictionary<string, CheckMetric> before = First(previous.Metrics, static metric => metric.Label);
        Dictionary<string, CheckMetric> after = First(current.Metrics, static metric => metric.Label);
        foreach (string label in after.Keys.Union(before.Keys)) {
            before.TryGetValue(label, out CheckMetric? old);
            after.TryGetValue(label, out CheckMetric? now);
            bool sameState = old != null && now != null && old.State == now.State;
            if (sameState && (old!.Value == now!.Value || DayCount.IsMatch(old.Value) && DayCount.IsMatch(now.Value))) {
                continue;
            }
            ChangeDirection direction = Direction(old?.State, now?.State);
            details.Add(new ChangeDetail {
                Kind = ChangeKind.Metric,
                Label = label,
                Previous = old?.Value,
                Current = now?.Value,
                Direction = direction,
                Importance = direction switch {
                    ChangeDirection.Worse => now!.State == MetricState.Error ? ChangeImportance.High : ChangeImportance.Medium,
                    ChangeDirection.Better => ChangeImportance.Low,
                    _ => control && old != null && now != null ? ChangeImportance.Medium : ChangeImportance.Low
                }
            });
        }
    }

    private static void AddFindings(List<ChangeDetail> details, CheckAssessment previous, CheckAssessment current) {
        List<CheckFinding> left = Problems(previous).ToList();
        foreach (CheckFinding finding in Problems(current)) {
            int match = left.FindIndex(old => SameFinding(old, finding));
            if (match < 0) {
                details.Add(Finding(ChangeKind.FindingAdded, finding, ChangeDirection.Worse, ImportanceOf(finding.Severity)));
                continue;
            }
            AssessmentSeverity old = left[match].Severity;
            left.RemoveAt(match);
            if (old != finding.Severity) {
                bool worse = finding.Severity > old;
                ChangeDetail detail = Finding(ChangeKind.FindingSeverity, finding, worse ? ChangeDirection.Worse : ChangeDirection.Better,
                    worse ? ImportanceOf(finding.Severity) : ChangeImportance.Low);
                detail.Previous = old.ToString();
                detail.Current = finding.Severity.ToString();
                details.Add(detail);
            }
        }
        foreach (CheckFinding finding in left) {
            details.Add(Finding(ChangeKind.FindingResolved, finding, ChangeDirection.Better, ChangeImportance.Low));
        }
    }

    private static void AddEvidence(List<ChangeDetail> details, CheckAssessment previous, CheckAssessment current, bool control) {
        ChangeImportance importance = control ? ChangeImportance.Medium : ChangeImportance.Low;
        Dictionary<string, List<string>> before = EvidenceItems(previous);
        Dictionary<string, List<string>> after = EvidenceItems(current);
        // Evidence that is present on one side only comes with a metric or finding that says why.
        foreach (string title in after.Keys.Where(before.ContainsKey)) {
            List<string> added = Without(after[title], before[title]);
            List<string> removed = Without(before[title], after[title]);
            for (int i = 0; i < Math.Max(added.Count, removed.Count); i++) {
                // A single replaced value reads better as "old → new" than as two lines.
                bool replaced = added.Count == 1 && removed.Count == 1;
                if (i < removed.Count) {
                    details.Add(new ChangeDetail { Kind = ChangeKind.Evidence, Label = title, Previous = removed[i], Current = replaced ? added[i] : null, Importance = importance });
                }
                if (i < added.Count && !replaced) {
                    details.Add(new ChangeDetail { Kind = ChangeKind.Evidence, Label = title, Current = added[i], Importance = importance });
                }
            }
        }
    }

    /// <summary>Entries per evidence title. Evidence that moves by itself, or that was cut at the row limit, says nothing about a change.</summary>
    private static Dictionary<string, List<string>> EvidenceItems(CheckAssessment check) {
        var items = new Dictionary<string, List<string>>(StringComparer.Ordinal);
        var skipped = new HashSet<string>(StringComparer.Ordinal);
        foreach (CheckEvidence evidence in check.Evidence) {
            if (evidence.Volatile || evidence.Omitted > 0) {
                skipped.Add(evidence.Title);
                continue;
            }
            if (!items.TryGetValue(evidence.Title, out List<string>? values)) {
                items[evidence.Title] = values = new List<string>();
            }
            values.AddRange(evidence.Kind switch {
                CheckEvidenceKind.Code => string.IsNullOrWhiteSpace(evidence.Text) ? Array.Empty<string>() : new[] { evidence.Text!.Trim() },
                CheckEvidenceKind.List => evidence.Items,
                _ => evidence.Rows.Select(static row => string.Join(" · ", row.Where(static cell => !string.IsNullOrWhiteSpace(cell))))
            });
        }
        foreach (string title in skipped) {
            items.Remove(title);
        }
        return items;
    }

    private static List<string> Without(List<string> items, List<string> other) {
        var remaining = other.GroupBy(static item => item, StringComparer.Ordinal).ToDictionary(static group => group.Key, static group => group.Count(), StringComparer.Ordinal);
        var result = new List<string>();
        foreach (string item in items) {
            if (remaining.TryGetValue(item, out int count) && count > 0) {
                remaining[item] = count - 1;
            } else {
                result.Add(item);
            }
        }
        return result;
    }

    private static bool IsComplete(CheckAssessment check) => check.EvidenceComplete && check.Outcome != CheckOutcome.Incomplete;

    private static IEnumerable<CheckFinding> Problems(CheckAssessment check) =>
        check.Findings.Where(static finding => finding.Severity != AssessmentSeverity.Info && !finding.IsEvidenceGap);

    // Messages can hold numbers that move, so the code identifies a finding when there is one.
    private static bool SameFinding(CheckFinding first, CheckFinding second) =>
        string.Equals(first.Target, second.Target, StringComparison.OrdinalIgnoreCase)
        && string.Equals(first.Code, second.Code, StringComparison.OrdinalIgnoreCase)
        && (!string.IsNullOrWhiteSpace(first.Code) || string.Equals(first.Message, second.Message, StringComparison.Ordinal));

    private static ChangeDetail Finding(ChangeKind kind, CheckFinding finding, ChangeDirection direction, ChangeImportance importance) => new() {
        Kind = kind, Label = finding.Message, Code = finding.Code, Target = finding.Target, Direction = direction, Importance = importance
    };

    private static ChangeImportance ImportanceOf(AssessmentSeverity severity) => severity == AssessmentSeverity.Error ? ChangeImportance.High : ChangeImportance.Medium;

    private static ChangeDirection Direction(MetricState? previous, MetricState? current) {
        // Neutral values and values that appear or disappear say nothing about better or worse on their own.
        if (previous is null or MetricState.Neutral || current is null or MetricState.Neutral || previous == current) {
            return ChangeDirection.Neutral;
        }
        return current > previous ? ChangeDirection.Worse : ChangeDirection.Better;
    }

    private static ChangeImportance Highest(List<ChangeDetail> details) => details.Count == 0 ? ChangeImportance.Low : details.Max(static detail => detail.Importance);

    private static ChangeDirection Overall(CheckChange change) {
        if (change.Details.Any(static detail => detail.Direction == ChangeDirection.Worse)) {
            return ChangeDirection.Worse;
        }
        return change.Details.Any(static detail => detail.Direction == ChangeDirection.Better) ? ChangeDirection.Better : ChangeDirection.Neutral;
    }

    private static int Rank(CheckChange change) => Rank(change.Direction, change.Importance);

    private static int Rank(ChangeDirection direction, ChangeImportance importance) => (ChangeImportance.High - importance) * 4 + direction switch {
        ChangeDirection.Worse => 0,
        ChangeDirection.Unknown => 1,
        ChangeDirection.Neutral => 2,
        _ => 3
    };

    private static Dictionary<string, DomainAssessment> ByDomain(DomainAssessmentReport report) => First(report.Domains, static domain => domain.Domain);

    private static Dictionary<string, CheckAssessment> ByKey(DomainAssessment domain) => First(domain.Checks, static check => check.Key);

    private static Dictionary<string, T> First<T>(IEnumerable<T> items, Func<T, string> key) {
        var result = new Dictionary<string, T>(StringComparer.OrdinalIgnoreCase);
        foreach (T item in items) {
            if (!result.ContainsKey(key(item))) {
                result[key(item)] = item;
            }
        }
        return result;
    }
}
