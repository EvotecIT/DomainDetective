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

    // Of the additional facts, only these are settings. The others describe the lookup or count something.
    private static readonly HashSet<string> SettingFacts = new(StringComparer.OrdinalIgnoreCase) {
        "Registrar", "Creation date", "Expiry date", "Has hold status", "Policy id", "Sending services", "Validation status"
    };

    // Lists that describe how a check was made, or that hold the time of the answer.
    private static readonly HashSet<string> LookupEvidence = new(StringComparer.OrdinalIgnoreCase) {
        "Event summaries", "Queried names", "Queried ports", "Queried service types", "Failed DNS queries", "Metadata query failures"
    };

    // Only a time passes by itself. Another number, such as a TLS version or a key length, tells problems apart.
    private static readonly Regex SingleLookalike = new(@"^Potential typosquat detected: (\S+) \(", RegexOptions.CultureInvariant);
    private static readonly Regex MovingNumber = new(@"(?<![\w.:-])\d+([.,]\d+)?\s?(ms|milliseconds?|s|sec|seconds?|min|minutes?|h|hours?|d|days?)(?![\w:-]|\.\w)", RegexOptions.CultureInvariant);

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
                change.Details.Add(Finding(ChangeKind.FindingAdded, finding, finding.Target, ChangeDirection.Unknown, ImportanceOf(finding.Severity)));
            }
            change.Direction = ChangeDirection.Unknown;
            change.Importance = Highest(change.Details);
            change.Details = change.Details.OrderBy(static detail => Rank(detail.Direction, detail.Importance)).ToList();
            change.Summary = change.Details.Count == 0 ? "Checked again, no problems found"
                : $"Checked again: {change.Details[0].Label}{Target(change.Details[0])}{More(change.Details)}";
            return change;
        }

        if (OtherScope(previous, current)) {
            change.Direction = ChangeDirection.Unknown;
            change.Importance = ChangeImportance.Low;
            change.Summary = "The two runs did not check the same things, so they cannot be compared";
            return change;
        }
        bool policyRead = !PolicyNotRead(previous, current) && !PolicyNotRead(current, previous);
        if (!policyRead) {
            // The DNS record can still be compared, and what is in the policy cannot.
            (previous, current) = (WithoutPolicy(previous, current), WithoutPolicy(current, previous));
        }
        bool control = current.Check is { } kind && ControlChecks.Contains(kind);
        AddMetrics(change.Details, previous, current, control);
        AddFindings(change.Details, previous, current);
        // Other checks list what they saw at that moment, such as remaining TTLs or the server that happened to answer.
        if (control) {
            AddFacts(change.Details, previous, current);
            AddEvidence(change.Details, previous, current);
        }
        if (policyRead) {
            AddOutcome(change.Details, previous, current);
        } else {
            change.Details.Add(new ChangeDetail {
                Kind = ChangeKind.Metric, Label = "Policy file", Previous = NotFetched(previous) ? "not read" : "read",
                Current = NotFetched(current) ? "not read" : "read", Direction = ChangeDirection.Unknown, Importance = ChangeImportance.Low
            });
        }
        if (change.Details.Count == 0) {
            return null;
        }
        change.Details = change.Details.OrderBy(static detail => Rank(detail.Direction, detail.Importance)).ToList();
        change.Importance = Highest(change.Details);
        change.Direction = Overall(change);
        change.Summary = Describe(change.Details[0]) + More(change.Details);
        return change;
    }

    private static string More(List<ChangeDetail> details) => details.Count > 1 ? $" (and {details.Count - 1} more)" : string.Empty;

    private static string Target(ChangeDetail detail) => string.IsNullOrWhiteSpace(detail.Target) ? string.Empty : $" ({detail.Target})";

    /// <summary>Describes a difference in one line, for example "Policy: reject → none".</summary>
    /// <param name="detail">Difference to describe.</param>
    public static string Describe(ChangeDetail detail) {
        if (detail == null) { throw new ArgumentNullException(nameof(detail)); }
        string target = Target(detail);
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

    private static void AddFacts(List<ChangeDetail> details, CheckAssessment previous, CheckAssessment current) {
        Dictionary<string, CheckFact> before = First(previous.Facts, static fact => fact.Label);
        foreach (CheckFact fact in First(current.Facts, static fact => fact.Label).Values) {
            // A value that only one of the results has may not have been available to the other.
            if (SettingFacts.Contains(fact.Label) && before.TryGetValue(fact.Label, out CheckFact? old)
                && !string.Equals(old.Value, fact.Value, StringComparison.OrdinalIgnoreCase)) {
                details.Add(new ChangeDetail { Kind = ChangeKind.Metric, Label = fact.Label, Previous = old.Value, Current = fact.Value, Importance = ChangeImportance.Medium });
            }
        }
    }

    private static void AddFindings(List<ChangeDetail> details, CheckAssessment previous, CheckAssessment current) {
        List<FindingTarget> resolved = Targets(previous);
        List<FindingTarget> added = Targets(current);
        // Certificate logs return another part of their data each time, so a name that is new here may have existed all along.
        bool sampled = IsSampled(current);
        // The same message first, so that a finding whose text holds a moving number only pairs with what is left.
        Pair(resolved, added, static (old, now) => string.Equals(old.Finding.Message, now.Finding.Message, StringComparison.Ordinal), sampled, details);
        // A name server behind anycast names the instance that answered, which is another one each time. The look-alike finding
        // names the first domains, which also differ when only the others changed.
        Pair(resolved, added, static (old, now) => !string.IsNullOrWhiteSpace(now.Finding.Code)
            && (now.Finding.Code is "NS.CHAOS.Hostname.Exposed" or DomainAssessmentBuilder.ActiveLookalikeCode || MovingNumber.Replace(old.Finding.Message, "#") == MovingNumber.Replace(now.Finding.Message, "#")), sampled, details);

        HashSet<FindingTarget> movedTargets = Moved(resolved, added);
        foreach (IGrouping<CheckFinding, FindingTarget> group in added.GroupBy(static item => item.Finding)) {
            bool moved = group.All(movedTargets.Contains);
            details.Add(Finding(ChangeKind.FindingAdded, group.Key, Join(group),
                sampled ? ChangeDirection.Unknown : moved ? ChangeDirection.Neutral : ChangeDirection.Worse,
                moved ? ChangeImportance.Low : ImportanceOf(group.Key.Severity)));
        }
        foreach (IGrouping<CheckFinding, FindingTarget> group in resolved.GroupBy(static item => item.Finding)) {
            details.Add(Finding(ChangeKind.FindingResolved, group.Key, Join(group),
                sampled ? ChangeDirection.Unknown : added.Any(item => SameCode(item.Finding, group.Key)) ? ChangeDirection.Neutral : ChangeDirection.Better,
                ChangeImportance.Low));
        }
    }

    /// <summary>Removes the findings both results have, and reports those whose severity changed.</summary>
    private static void Pair(List<FindingTarget> before, List<FindingTarget> after, Func<FindingTarget, FindingTarget, bool> same, bool sampled, List<ChangeDetail> details) {
        var changed = new List<(FindingTarget Now, AssessmentSeverity Old)>();
        for (int i = after.Count - 1; i >= 0; i--) {
            FindingTarget now = after[i];
            int match = before.FindIndex(old => string.Equals(old.Target, now.Target, StringComparison.OrdinalIgnoreCase)
                && string.Equals(old.Finding.Code, now.Finding.Code, StringComparison.OrdinalIgnoreCase) && same(old, now));
            if (match < 0) {
                continue;
            }
            if (before[match].Finding.Severity != now.Finding.Severity) {
                changed.Insert(0, (now, before[match].Finding.Severity));
            }
            before.RemoveAt(match);
            after.RemoveAt(i);
        }
        foreach (var group in changed.GroupBy(static item => (item.Now.Finding, item.Old))) {
            CheckFinding finding = group.Key.Finding;
            bool worse = finding.Severity > group.Key.Old;
            ChangeDetail detail = Finding(ChangeKind.FindingSeverity, finding, Join(group.Select(static item => item.Now)),
                sampled ? ChangeDirection.Unknown : worse ? ChangeDirection.Worse : ChangeDirection.Better, worse ? ImportanceOf(finding.Severity) : ChangeImportance.Low);
            detail.Previous = group.Key.Old.ToString();
            detail.Current = finding.Severity.ToString();
            details.Add(detail);
        }
    }

    /// <summary>Hosts whose problem took the place of one that was at least as severe on a host that no longer has it.</summary>
    private static HashSet<FindingTarget> Moved(List<FindingTarget> resolved, List<FindingTarget> added) {
        var moved = new HashSet<FindingTarget>();
        List<FindingTarget> before = resolved.OrderByDescending(static item => item.Finding.Severity).ToList();
        foreach (FindingTarget now in added.OrderByDescending(static item => item.Finding.Severity)) {
            int match = before.FindIndex(old => SameCode(old.Finding, now.Finding) && old.Finding.Severity >= now.Finding.Severity);
            if (match >= 0) {
                before.RemoveAt(match);
                moved.Add(now);
            }
        }
        return moved;
    }

    private static bool SameCode(CheckFinding first, CheckFinding second) =>
        !string.IsNullOrWhiteSpace(first.Code) && string.Equals(first.Code, second.Code, StringComparison.OrdinalIgnoreCase);

    /// <summary>One entry per host of a finding, because reports join the hosts in the order they answered.</summary>
    private static List<FindingTarget> Targets(CheckAssessment check) => Problems(check)
        // A shared DKIM key is reported on the selector that was read last, and its message names all of them.
        .SelectMany(static finding => (finding.Code == "DKIM.Key.Reused" ? string.Empty : SavedLookalike(finding) ?? finding.Target ?? string.Empty).Split(new[] { ", " }, StringSplitOptions.None)
            .Select(target => new FindingTarget(finding, target.Trim()))).ToList();

    // Version 1.0.1 saved one finding per look-alike domain, and named that domain only in the message.
    private static string? SavedLookalike(CheckFinding finding) =>
        finding.Code == DomainAssessmentBuilder.ActiveLookalikeCode && SingleLookalike.Match(finding.Message) is { Success: true } match ? match.Groups[1].Value : null;

    private static string? Join(IEnumerable<FindingTarget> items) {
        string targets = string.Join(", ", items.Select(static item => item.Target).Where(static target => target.Length > 0));
        return targets.Length == 0 ? null : targets;
    }

    private static void AddEvidence(List<ChangeDetail> details, CheckAssessment previous, CheckAssessment current) {
        // Registries write host names and DS digests in different cases; keys and policies are compared as they are.
        StringComparer comparer = current.Check is HealthCheckType.NS or HealthCheckType.DELEGATION or HealthCheckType.MX or HealthCheckType.RDAP or HealthCheckType.DNSSEC
            ? StringComparer.OrdinalIgnoreCase : StringComparer.Ordinal;
        Dictionary<string, List<string>?> before = EvidenceItems(previous, current);
        Dictionary<string, List<string>?> after = EvidenceItems(current, previous);
        foreach (string title in after.Keys.Union(before.Keys)) {
            // DS records are missing when their lookup failed, and from results saved before they were included.
            if (title == "DS records" && !(HasDsRecords(previous) && HasDsRecords(current) && FactValue(previous, "Validated zone") == FactValue(current, "Validated zone"))) {
                continue;
            }
            // A list that only one result has was published or withdrawn; one that is null cannot be compared.
            List<string>? old = before.TryGetValue(title, out List<string>? oldItems) ? oldItems : new List<string>();
            List<string>? now = after.TryGetValue(title, out List<string>? nowItems) ? nowItems : new List<string>();
            if (old == null || now == null) {
                continue;
            }
            List<string> added = Without(now, old, comparer);
            List<string> removed = Without(old, now, comparer);
            for (int i = 0; i < Math.Max(added.Count, removed.Count); i++) {
                // A single replaced value reads better as "old → new" than as two lines.
                bool replaced = added.Count == 1 && removed.Count == 1;
                if (i < removed.Count) {
                    details.Add(new ChangeDetail { Kind = ChangeKind.Evidence, Label = title, Previous = removed[i], Current = replaced ? added[i] : null, Importance = ChangeImportance.Medium });
                }
                if (i < added.Count && !replaced) {
                    details.Add(new ChangeDetail { Kind = ChangeKind.Evidence, Label = title, Current = added[i], Importance = ChangeImportance.Medium });
                }
            }
        }
    }

    /// <summary>
    /// Entries per evidence title. The entries are null for evidence that moves by itself or was cut at the row limit, because
    /// it says nothing about a change. Tables are reduced to the columns both results have, as a later version can add one.
    /// </summary>
    private static Dictionary<string, List<string>?> EvidenceItems(CheckAssessment check, CheckAssessment other) {
        var items = new Dictionary<string, List<string>?>(StringComparer.Ordinal);
        foreach (CheckEvidence evidence in check.Evidence) {
            if (evidence.Volatile || evidence.Omitted > 0 || LookupEvidence.Contains(evidence.Title)) {
                items[evidence.Title] = null;
                continue;
            }
            if (!items.TryGetValue(evidence.Title, out List<string>? values)) {
                items[evidence.Title] = values = new List<string>();
            }
            values?.AddRange(evidence.Kind switch {
                CheckEvidenceKind.Code => string.IsNullOrWhiteSpace(evidence.Text) ? Array.Empty<string>() : new[] { evidence.Text!.Trim() },
                CheckEvidenceKind.List => evidence.Items,
                _ => Rows(evidence, other.Evidence.FirstOrDefault(match => match.Title == evidence.Title))
            });
        }
        return items;
    }

    private static IEnumerable<string> Rows(CheckEvidence evidence, CheckEvidence? other) => evidence.Rows.Select(row => string.Join(" · ",
        row.Where((cell, i) => !string.IsNullOrWhiteSpace(cell)
            && (other == null || i >= evidence.Columns.Count || other.Columns.Count == 0 || other.Columns.Contains(evidence.Columns[i])))));

    /// <summary>Some checks only count their problems, so a different outcome can be all there is to see.</summary>
    private static void AddOutcome(List<ChangeDetail> details, CheckAssessment previous, CheckAssessment current) {
        int step = Severity(current.Outcome) - Severity(previous.Outcome);
        ChangeDirection direction = step > 0 ? ChangeDirection.Worse : ChangeDirection.Better;
        // A problem that moved to another host, or that a sample happened to include, is already described.
        if (step == 0 || IsSampled(current) || details.Any(detail => detail.Direction == direction)) {
            return;
        }
        details.Add(new ChangeDetail {
            Kind = ChangeKind.Metric,
            Label = "Result",
            Previous = previous.Outcome.ToString(),
            Current = current.Outcome.ToString(),
            Direction = direction,
            Importance = step < 0 ? ChangeImportance.Low : current.Outcome == CheckOutcome.Error ? ChangeImportance.High : ChangeImportance.Medium
        });
    }

    private static int Severity(CheckOutcome outcome) => outcome switch {
        CheckOutcome.Error => 2,
        CheckOutcome.Warning => 1,
        _ => 0
    };

    private static bool IsSampled(CheckAssessment check) => check.Check == HealthCheckType.SUBDOMAINS;

    private static List<string> Without(List<string> items, List<string> other, StringComparer comparer) {
        var remaining = other.GroupBy(static item => item, comparer).ToDictionary(static group => group.Key, static group => group.Count(), comparer);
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

    private static bool IsComplete(CheckAssessment check) => check.EvidenceComplete && check.Outcome != CheckOutcome.Incomplete
        && !(check.Check == HealthCheckType.DNSSEC && FactValue(check, "Validation status")?.Replace(" ", string.Empty).Equals(nameof(DnssecValidationStatus.NotChecked), StringComparison.OrdinalIgnoreCase) == true);

    /// <summary>Whether only the other result read the MTA-STS policy file, so that a policy missing here was not withdrawn.</summary>
    private static bool PolicyNotRead(CheckAssessment check, CheckAssessment other) => check.Check == HealthCheckType.MTASTS
        && NotFetched(check) && !NotFetched(other) && other.Metrics.Any(static metric => metric.Label == "Mode");

    private static CheckAssessment WithoutPolicy(CheckAssessment check, CheckAssessment other) => new() {
        Key = check.Key,
        Check = check.Check,
        Outcome = check.Outcome,
        Metrics = check.Metrics.Where(static metric => metric.Label is not ("Mode" or "Cached for" or "MX covered")).ToList(),
        Findings = check.Findings.Where(finding => NotFetched(check) || finding.Code == "MTASTS.Record.Missing"
            // An invalid DNS record and an invalid policy share a code, so it counts only when the DNS lookup alone shows it too.
            || finding.Code == InvalidMtaSts && other.Findings.Any(static item => item.Code == InvalidMtaSts)).ToList(),
        Facts = check.Facts
    };

    private const string InvalidMtaSts = "MTASTS.Policy.Invalid";

    /// <summary>Whether two results are about other ports, services or DKIM selectors, which a caller can choose.</summary>
    private static bool OtherScope(CheckAssessment previous, CheckAssessment current) => current.Check == HealthCheckType.DKIM
        ? FactValue(previous, "Selectors checked") is { } selectors && FactValue(current, "Selectors checked") is { } now && selectors != now
            || SelectorNotAnswered(previous, current) || SelectorNotAnswered(current, previous)
        : current.Check == HealthCheckType.DANE && new[] { "Queried ports", "Queried service types" }.Any(title => Listed(previous, title) is { Count: > 0 } before
            && Listed(current, title) is { Count: > 0 } after && !before.SetEquals(after));

    /// <summary>Whether a DKIM selector that the other result found could not be looked up here, so that it was not withdrawn.</summary>
    private static bool SelectorNotAnswered(CheckAssessment check, CheckAssessment other) {
        string[] names = (FactValue(check, "Selectors without an answer") ?? string.Empty).Split(new[] { ", " }, StringSplitOptions.RemoveEmptyEntries);
        return names.Length > 0 && other.Evidence.Where(static evidence => evidence.Title == "Selectors")
            .Any(evidence => evidence.Omitted > 0 || evidence.Rows.Any(row => names.Contains(row[0], StringComparer.OrdinalIgnoreCase)));
    }

    private static HashSet<string> Listed(CheckAssessment check, string title) =>
        new(check.Evidence.Where(evidence => evidence.Title == title).SelectMany(static evidence => evidence.Items), StringComparer.OrdinalIgnoreCase);

    private static bool HasDsRecords(CheckAssessment check) => FactValue(check, "DS records read") == "Yes";

    private static string? FactValue(CheckAssessment check, string label) => check.Facts.FirstOrDefault(fact => fact.Label == label)?.Value;

    private static bool NotFetched(CheckAssessment check) => FactValue(check, "Policy file") == "Not fetched";

    private static IEnumerable<CheckFinding> Problems(CheckAssessment check) =>
        check.Findings.Where(static finding => finding.Severity != AssessmentSeverity.Info && !finding.IsEvidenceGap);

    private static ChangeDetail Finding(ChangeKind kind, CheckFinding finding, string? target, ChangeDirection direction, ChangeImportance importance) => new() {
        Kind = kind, Label = finding.Message, Code = finding.Code, Target = target, Direction = direction, Importance = importance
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
        if (change.Details.Any(static detail => detail.Direction == ChangeDirection.Better)) {
            return ChangeDirection.Better;
        }
        return change.Details.Any(static detail => detail.Direction == ChangeDirection.Unknown) ? ChangeDirection.Unknown : ChangeDirection.Neutral;
    }

    private readonly struct FindingTarget {
        internal FindingTarget(CheckFinding finding, string target) {
            Finding = finding;
            Target = target;
        }

        internal CheckFinding Finding { get; }

        internal string Target { get; }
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
