using System;
using System.Collections.Generic;
using System.Linq;
using ConsoleMonster.Layout;
using ConsoleMonster.Styling;
using ConsoleMonster.Text;
using ConsoleMonster.Widgets;

namespace DomainDetective.Reports.Console;

public static partial class CertificateInventoryConsoleView {
    /// <summary>Which endpoints changed over all snapshots, and what kind of change it was.</summary>
    /// <param name="drift">Changes to draw.</param>
    /// <param name="maxRows">Endpoints listed by name.</param>
    public static IWidget Build(CertificateInventoryDriftSummary drift, int maxRows = 20) {
        if (drift == null) throw new ArgumentNullException(nameof(drift));
        int changed = drift.EndpointsWithAnyChange;
        var page = new Rows { Gap = 1 };
        page.Add(new HeaderBar("Certificate history") {
            Subtitle = ViewParts.Plural(drift.EndpointCount, "endpoint"),
            Detail = ViewParts.Plural(drift.SnapshotCount, "snapshot")
        });
        var overall = new Rows { Gap = 1 };
        overall.Add(ViewParts.Figure(ViewParts.Number(changed), drift.EndpointsWithHighSeverityDrift > 0 ? StatusKind.Fail
            : drift.EndpointsWithMediumSeverityDrift > 0 ? StatusKind.Warn : changed > 0 ? StatusKind.Info : StatusKind.Pass));
        overall.Add(TextBlock.Plain(changed == 1 ? "endpoint changed" : "endpoints changed"));
        overall.Add(ViewParts.Counts(
            ("High", drift.EndpointsWithHighSeverityDrift, ThemeToken.Fail),
            ("Medium", drift.EndpointsWithMediumSeverityDrift, ThemeToken.Warn),
            ("Low", drift.EndpointsWithLowSeverityDrift, ThemeToken.Info)));
        var kinds = new Dictionary<string, int> {
            ["Certificate"] = drift.EndpointsWithCertificateChange,
            ["Issuer"] = drift.EndpointsWithIssuerChange,
            ["Expiry date"] = drift.EndpointsWithExpiryChange,
            ["Service"] = drift.EndpointsWithServiceChange,
            ["Allowed use"] = drift.EndpointsWithAuthenticationProfileChange,
            ["Chain source"] = drift.EndpointsWithChainSourceChange
        };
        page.Add(ViewParts.Pair(new Panel(overall, "Overall"), new Panel(ViewParts.Top(kinds, kinds.Count), "What changed, by number of endpoints"), 40));

        var list = new Rows { Gap = 1 };
        foreach (CertificateInventoryEndpointDrift endpoint in drift.Endpoints.Take(maxRows)) {
            var changes = new List<string>();
            Changed(changes, "expires", endpoint.ExpiryChanged, ViewParts.Date(endpoint.PreviousNotAfterUtc), ViewParts.Date(endpoint.CurrentNotAfterUtc));
            Changed(changes, "issuer", endpoint.IssuerChanged, endpoint.PreviousIssuer, endpoint.CurrentIssuer);
            Changed(changes, "service", endpoint.ServiceChanged, endpoint.PreviousService, endpoint.CurrentService);
            Changed(changes, "allowed use", endpoint.AuthenticationProfileChanged, endpoint.PreviousAuthenticationProfile, endpoint.CurrentAuthenticationProfile);
            Changed(changes, "chain source", endpoint.ChainSourceChanged, endpoint.PreviousChainSource, endpoint.CurrentChainSource);
            string note = endpoint.LastChangedAtUtc.HasValue ? $"changed {ViewParts.Date(endpoint.LastChangedAtUtc)}, " : string.Empty;
            list.Add(ViewParts.Finding(endpoint.ChangeKinds.Count == 0 ? StatusKind.Pass : Severity(endpoint.DriftSeverity), $"{endpoint.Host}:{endpoint.Port}",
                $"{Place(endpoint.CurrentService ?? endpoint.Service, endpoint.ProbeVantage)}, {note}{ViewParts.Plural(endpoint.DistinctCertificateCount, "certificate")} in {ViewParts.Plural(endpoint.ObservationCount, "snapshot")}", string.Join("\n", changes)));
        }
        ViewParts.End(list, Math.Min(maxRows, drift.Endpoints.Count), drift.EndpointsTruncatedByMaxEndpoints + Math.Max(0, drift.Endpoints.Count - maxRows),
            changed == 0 ? "Nothing changed." : NoMatch);
        page.Add(new Panel(list, "Endpoints"));
        return page;
    }

    /// <summary>How many endpoints follow the policy, which rules are broken and where.</summary>
    /// <param name="policy">Policy result to draw.</param>
    /// <param name="maxRows">Endpoints listed by name.</param>
    public static IWidget Build(CertificateInventoryPolicySummary policy, int maxRows = 20) {
        if (policy == null) throw new ArgumentNullException(nameof(policy));
        int total = policy.CompliantEndpointCount + policy.ViolationEndpointCount;
        int serious = policy.CriticalViolationCount + policy.HighViolationCount;
        var page = new Rows { Gap = 1 };
        page.Add(new HeaderBar("Certificate policy") { Subtitle = $"{policy.BaselineProfile} baseline", Detail = ViewParts.Plural(policy.EndpointCount, "endpoint") });
        var overall = new Rows { Gap = 1 };
        if (total > 0) {
            // Rounded down, so 100 always means every endpoint.
            overall.Add(ViewParts.Figure(ViewParts.Number(policy.CompliantEndpointCount * 100 / total),
                policy.ViolationEndpointCount == 0 ? StatusKind.Pass : serious > 0 ? StatusKind.Fail : StatusKind.Warn));
            overall.Add(TextBlock.Plain("percent of endpoints follow the policy"));
        } else {
            overall.Add(TextBlock.Plain("No endpoint to judge.", ThemeToken.Muted));
        }
        overall.Add(ViewParts.Counts(("Follow it", policy.CompliantEndpointCount, ThemeToken.Pass), ("Do not", policy.ViolationEndpointCount, ThemeToken.Fail)));
        page.Add(ViewParts.Pair(new Panel(overall, "Overall"), new Panel(Codes(policy.ViolationCodeCounts), "Broken rules, by number of endpoints"), 40));

        var list = new Rows { Gap = 1 };
        List<CertificateInventoryEndpointPolicy> listed = policy.Endpoints.OrderBy(static endpoint => endpoint.Violations.Count == 0).ToList(); // Compliant ones are only there when asked for.
        foreach (CertificateInventoryEndpointPolicy endpoint in listed.Take(maxRows)) {
            list.Add(ViewParts.Finding(Severity(endpoint.MaxViolationSeverity), $"{endpoint.Host}:{endpoint.Port}", $"{(endpoint.Violations.Count == 0 ? "Follows the policy" : endpoint.MaxViolationSeverity)}, {endpoint.Issuer}",
                string.Join("\n", endpoint.Violations.Select(static violation => violation.Message))));
        }
        ViewParts.End(list, Math.Min(maxRows, listed.Count), policy.EndpointsTruncatedByMaxEndpoints + Math.Max(0, listed.Count - maxRows),
            policy.ViolationEndpointCount == 0 ? "Every endpoint follows the policy." : NoMatch);
        page.Add(new Panel(list, "Look at first"));
        return page;
    }

    /// <summary>Whether the inventory follows the policy better or worse than before.</summary>
    /// <param name="drift">Policy comparison to draw.</param>
    /// <param name="maxRows">Endpoints listed by name.</param>
    public static IWidget Build(CertificateInventoryPolicyDriftSummary drift, int maxRows = 20) {
        if (drift == null) throw new ArgumentNullException(nameof(drift));
        int before = drift.PreviousViolationEndpointCount;
        int now = drift.CurrentViolationEndpointCount;
        var page = new Rows { Gap = 1 };
        page.Add(new HeaderBar("Certificate policy changes") {
            Subtitle = $"{ViewParts.Time(drift.PreviousCapturedAtUtc)} to {ViewParts.Time(drift.CurrentCapturedAtUtc)}", Detail = $"{drift.BaselineProfile} baseline"
        });
        var overall = new Rows { Gap = 1 };
        overall.Add(ViewParts.Figure(now > before ? $"+{ViewParts.Number(now - before)}" : ViewParts.Number(now - before),
            now > before ? StatusKind.Fail : now < before ? StatusKind.Pass : StatusKind.Info));
        overall.Add(TextBlock.Plain("endpoints that break the policy"));
        overall.Add(new BarChart().Add("Before", before, ThemeToken.Muted).Add("Now", now, now > before ? ThemeToken.Fail : ThemeToken.Pass));
        page.Add(ViewParts.Pair(new Panel(overall, "Overall"), new Rows(
            new Panel(Codes(drift.NewViolationCodeCounts), "Newly broken rules"),
            new Panel(Codes(drift.ResolvedViolationCodeCounts, ThemeToken.Pass), "Fixed")), 40));

        var list = new Rows { Gap = 1 };
        List<CertificateInventoryEndpointPolicyDrift> changed = drift.Endpoints.OrderBy(static endpoint => endpoint.Status == "Unchanged").ToList();
        foreach (CertificateInventoryEndpointPolicyDrift endpoint in changed.Take(maxRows)) {
            var lines = new List<string>();
            if (endpoint.NewViolationCodes.Count > 0) {
                lines.Add($"new: {string.Join(", ", endpoint.NewViolationCodes.Select(Reason))}");
            }
            if (endpoint.ResolvedViolationCodes.Count > 0) {
                lines.Add($"fixed: {string.Join(", ", endpoint.ResolvedViolationCodes.Select(Reason))}");
            }
            foreach ((string kind, string line) in new[] {
                ("severity", $"worst broken rule: {endpoint.PreviousMaxViolationSeverity} → {endpoint.CurrentMaxViolationSeverity}"),
                ("risk", $"risk: {endpoint.PreviousRiskSeverity} {endpoint.PreviousRiskScore} → {endpoint.CurrentRiskSeverity} {endpoint.CurrentRiskScore}"),
                ("issuer", $"issuer: {endpoint.PreviousIssuer ?? "-"} → {endpoint.CurrentIssuer ?? "-"}"),
                ("expiry", $"expires: {ViewParts.Date(endpoint.PreviousNotAfterUtc)} → {ViewParts.Date(endpoint.CurrentNotAfterUtc)}")
            }) {
                if (endpoint.ChangeKinds.Contains(kind)) {
                    lines.Add(line);
                }
            }
            StatusKind status = endpoint.CurrentViolationCount > endpoint.PreviousViolationCount ? StatusKind.Fail
                : endpoint.CurrentViolationCount < endpoint.PreviousViolationCount ? StatusKind.Pass : StatusKind.Info;
            list.Add(ViewParts.Finding(status, $"{endpoint.Host}:{endpoint.Port}",
                $"{endpoint.Status}, {endpoint.PreviousViolationCount} broken before, {endpoint.CurrentViolationCount} now", string.Join("\n", lines)));
        }
        ViewParts.End(list, Math.Min(maxRows, changed.Count), drift.EndpointsTruncatedByMaxEndpoints + Math.Max(0, changed.Count - maxRows),
            drift.EndpointsWithAnyPolicyChange == 0 ? "Nothing changed." : NoMatch);
        page.Add(new Panel(list, "Endpoints"));
        Warnings(page, drift.Warnings);
        return page;
    }

    /// <summary>Certificates used in more than one place. Losing one of them affects every endpoint listed.</summary>
    /// <param name="reuse">Reuse result to draw.</param>
    /// <param name="maxRows">Certificates listed by name.</param>
    public static IWidget Build(CertificateInventoryReuseSummary reuse, int maxRows = 20) {
        if (reuse == null) throw new ArgumentNullException(nameof(reuse));
        var page = new Rows { Gap = 1 };
        page.Add(new HeaderBar("Shared certificates") {
            Subtitle = $"{ViewParts.Plural(reuse.CertificateCount, "certificate")} on {ViewParts.Plural(reuse.EndpointCount, "endpoint")}",
            Detail = ViewParts.Plural(reuse.SnapshotCount, "snapshot")
        });
        var overall = new Rows { Gap = 1 };
        overall.Add(ViewParts.Figure(ViewParts.Number(reuse.MultiEndpointCertificateCount), StatusKind.Info));
        overall.Add(TextBlock.Plain(reuse.MultiEndpointCertificateCount == 1 ? "certificate on several endpoints" : "certificates on several endpoints"));
        overall.Add(new StatusList()
            .Add("On different services", StatusKind.Info, ViewParts.Number(reuse.CrossServiceCertificateCount))
            .Add("Wildcard", StatusKind.Info, ViewParts.Number(reuse.WildcardCertificateCount)));
        var bars = new BarChart();
        foreach (CertificateInventoryCertificateReuse certificate in reuse.Certificates.Take(MaxNames)) {
            bars.Add(RichText.Plain(certificate.Subject), certificate.EndpointCount);
        }
        page.Add(ViewParts.Pair(new Panel(overall, "Overall"),
            new Panel(reuse.Certificates.Count > 0 ? bars : TextBlock.Plain(reuse.CertificatesTruncatedByMaxCertificates > 0 ? "Not listed" : "None", ThemeToken.Muted), "Endpoints per certificate"), 40));

        var list = new Rows { Gap = 1 };
        foreach (CertificateInventoryCertificateReuse certificate in reuse.Certificates.Take(maxRows)) {
            string places = string.Join(", ", certificate.Endpoints.Take(MaxNames).Select(static endpoint => $"{endpoint.Host}:{endpoint.Port}"));
            int more = certificate.EndpointCount - Math.Min(MaxNames, certificate.Endpoints.Count);
            list.Add(ViewParts.Finding(StatusKind.Info, certificate.Subject,
                $"{certificate.Issuer}, expires {ViewParts.Date(certificate.NotAfterUtc)}{(certificate.HasWildcardSan ? ", wildcard" : string.Empty)}",
                more > 0 ? $"{places} and {more} more" : places));
        }
        ViewParts.End(list, Math.Min(maxRows, reuse.Certificates.Count), reuse.CertificatesTruncatedByMaxCertificates + Math.Max(0, reuse.Certificates.Count - maxRows), string.Empty);
        if (reuse.Certificates.Count + reuse.CertificatesTruncatedByMaxCertificates > 0) {
            page.Add(new Panel(list, "Where each one is used"));
        }
        return page;
    }

    /// <summary>How the inventory grew and how its certificates fared from snapshot to snapshot.</summary>
    /// <param name="snapshots">Snapshots to draw, in any order.</param>
    /// <param name="leftOut">Snapshots that matched but were not loaded because of a limit.</param>
    public static IWidget Build(IReadOnlyCollection<CertificateInventorySnapshot> snapshots, int leftOut = 0) {
        if (snapshots == null) throw new ArgumentNullException(nameof(snapshots));
        var history = snapshots.OrderByDescending(static snapshot => snapshot.CapturedAtUtc).Select(static snapshot => {
            List<CertificateInventoryEntry> entries = (snapshot.Entries ?? new List<CertificateInventoryEntry>()).Where(static entry => entry != null).ToList();
            int expired = entries.Count(entry => entry.NotAfterUtc <= snapshot.CapturedAtUtc);
            int valid = entries.Count(entry => entry.Valid && !(entry.NotAfterUtc <= snapshot.CapturedAtUtc));
            return (snapshot.CapturedAtUtc, Total: entries.Count, Valid: valid, Expired: expired, Other: entries.Count - valid - expired, Counted: !snapshot.EntriesOmitted);
        }).ToList();
        var page = new Rows { Gap = 1 };
        page.Add(new HeaderBar("Certificate snapshots") {
            Subtitle = ViewParts.Plural(history.Count, "snapshot"),
            Detail = history.Count == 0 ? null : $"{ViewParts.Date(history[history.Count - 1].CapturedAtUtc)} to {ViewParts.Date(history[0].CapturedAtUtc)}"
        });
        if (history.Count == 0) {
            page.Add(TextBlock.Plain(leftOut > 0 ? $"{ViewParts.Plural(leftOut, "snapshot")} not listed because of the limit." : "No snapshots.", ThemeToken.Muted));
            return page;
        }
        var latest = new Rows { Gap = 1 };
        latest.Add(!history[0].Counted ? ViewParts.Figure("?", StatusKind.Info) : ViewParts.Figure(ViewParts.Number(history[0].Total), history[0].Expired > 0 ? StatusKind.Fail : history[0].Other > 0 ? StatusKind.Warn : StatusKind.Pass));
        latest.Add(TextBlock.Plain(history[0].Counted ? "certificates in the latest snapshot" : "The snapshots were loaded without their certificates."));
        latest.Add(ViewParts.Counts(("Valid", history[0].Valid, ThemeToken.Pass), ("Other problems", history[0].Other, ThemeToken.Warn), ("Expired", history[0].Expired, ThemeToken.Fail)));

        var found = new BarChart();
        var bad = new BarChart();
        foreach (var snapshot in history.Take(MaxHistory)) {
            string time = ViewParts.Time(snapshot.CapturedAtUtc);
            if (!snapshot.Counted) {
                found.Missing(time, "not loaded");
                bad.Missing(time, "not loaded");
                continue;
            }
            found.Add(time, snapshot.Total);
            bad.Add(time, snapshot.Total - snapshot.Valid, snapshot.Total == snapshot.Valid ? ThemeToken.Pass : ThemeToken.Warn);
        }
        var trend = new Columns { Gap = 1, CollapseBelow = ViewParts.SideBySide }
            .Add(new Panel(latest, "Latest"), LayoutSize.Fixed(40))
            .Add(new Panel(found, "Certificates"), LayoutSize.Fraction())
            .Add(new Panel(bad, "Not valid"), LayoutSize.Fraction());
        page.Add(trend);
        ViewParts.AddMore(page, history.Count - MaxHistory);
        if (leftOut > 0) {
            page.Add(TextBlock.Plain($"{ViewParts.Plural(leftOut, "more snapshot")} matched but the limit left them out.", ThemeToken.Muted));
        }
        return page;
    }

    /// <summary>What a capture found, how the certificates fared and what it left out.</summary>
    /// <param name="capture">Capture to draw.</param>
    public static IWidget Build(CertificateInventoryCaptureResult capture) {
        if (capture == null) throw new ArgumentNullException(nameof(capture));
        var page = new Rows { Gap = 1 };
        page.Add(new HeaderBar("Certificate capture") {
            Subtitle = ViewParts.Plural(capture.DomainCount, "domain"), Detail = ViewParts.Date(capture.CapturedAtUtc)
        });
        int other = Math.Max(0, capture.EntryCount - capture.ValidCount - capture.ExpiredCount - capture.FailedCount);
        var overall = new Rows { Gap = 1 };
        overall.Add(ViewParts.Figure(ViewParts.Number(capture.EntryCount), capture.ExpiredCount > 0 ? StatusKind.Fail : capture.FailedCount + other > 0 ? StatusKind.Warn : StatusKind.Pass));
        overall.Add(TextBlock.Plain(capture.EntryCount == 1 ? "endpoint checked" : "endpoints checked"));
        overall.Add(ViewParts.Counts(
            ("Valid", capture.ValidCount, ThemeToken.Pass), ("Other problems", other, ThemeToken.Warn),
            ("Expired", capture.ExpiredCount, ThemeToken.Fail), ("No certificate", capture.FailedCount, ThemeToken.Muted)));
        var found = new Dictionary<string, int> {
            ["Websites"] = capture.HttpsEndpointCount, ["Mail"] = capture.MailEndpointCount, ["FTP"] = capture.FtpTlsEndpointCount,
            ["Mail server names"] = capture.MxHostCount, ["Subdomains from certificate logs"] = capture.CtDiscoveredSubdomainCount
        };
        page.Add(ViewParts.Pair(new Panel(overall, "Result"), new Panel(ViewParts.Top(found, found.Count), "Found"), 40));

        var effort = new Dictionary<string, int> {
            ["Websites asked now"] = capture.ProbedHttpsCount, ["Mail asked now"] = capture.ProbedMailCount, ["FTP asked now"] = capture.ProbedFtpTlsCount,
            ["Kept from a recent snapshot"] = capture.ReusedRecentEntryCount, ["Known failures, not retried"] = capture.ReusedRecentFailureEntryCount
        };
        var skipped = new Dictionary<string, int> {
            ["Names that do not resolve"] = capture.CtSkippedUnresolvedHttpsPromotionCount,
            ["Unlikely names"] = capture.CtSkippedLowConfidenceHttpsPromotionCount,
            ["Duplicates"] = capture.CtSkippedDuplicateHttpsPromotionCount + capture.MxDuplicateHostCount + capture.MxSkippedDuplicateHttpsPromotionCount,
            ["Invalid mail server names"] = capture.MxInvalidArtifactCount,
            ["Websites over the limit"] = capture.HttpsTargetCountDroppedByLimit,
            ["Mail over the limit"] = capture.MailTargetCountDroppedByLimit,
            ["FTP over the limit"] = capture.FtpTlsTargetCountDroppedByLimit
        };
        page.Add(ViewParts.Pair(new Panel(ViewParts.Top(effort, effort.Count), "Work done"), new Panel(ViewParts.Top(skipped, skipped.Count, ThemeToken.Warn), "Left out")));

        List<TargetDecisionSummaryEntry> notable = (capture.TargetDecisionSummary ?? new List<TargetDecisionSummaryEntry>())
            .Where(static decision => !string.Equals(decision.Severity, "informational", StringComparison.OrdinalIgnoreCase))
            .OrderByDescending(static decision => decision.Count).ToList();
        if (notable.Count > 0) {
            var list = new Rows { Gap = 1 };
            foreach (TargetDecisionSummaryEntry decision in notable.Take(MaxNames)) {
                string examples = decision.ExampleTargets.Count > 0 ? $"\nfor example {string.Join(", ", decision.ExampleTargets.Take(3))}" : string.Empty;
                list.Add(ViewParts.Finding(StatusKind.Warn, Words(decision.Reason), $"{ViewParts.Plural(decision.Count, "target")}", decision.RecommendedAction + examples));
            }
            ViewParts.AddMore(list, notable.Count - MaxNames);
            page.Add(new Panel(list, "Worth checking"));
        }
        Warnings(page, capture.Warnings);
        if (!string.IsNullOrWhiteSpace(capture.SnapshotPath)) {
            page.Add(TextBlock.Plain($"Saved to {capture.SnapshotPath}", ThemeToken.Muted));
        }
        return page;
    }

    private const int MaxHistory = 14;

    private static IWidget Codes(IEnumerable<KeyValuePair<string, int>> counts, ThemeToken role = ThemeToken.Warn) =>
        ViewParts.Top(counts.GroupBy(static item => Reason(item.Key)).Select(static group => new KeyValuePair<string, int>(group.Key, group.Sum(static item => item.Value))), 10, role);

    private static StatusKind Severity(string severity) => severity switch {
        "Critical" or "High" => StatusKind.Fail,
        "Medium" => StatusKind.Warn,
        "None" => StatusKind.Pass,
        _ => StatusKind.Info
    };

    private static void Changed(List<string> changes, string name, bool changed, string? before, string? after) {
        if (changed) {
            // The flag covers the whole history, the values only the last two snapshots.
            changes.Add(string.Equals(before, after, StringComparison.OrdinalIgnoreCase) ? $"{name}: {after ?? "-"}, was different before" : $"{name}: {before ?? "-"} → {after ?? "-"}");
        }
    }

    private static void Warnings(Rows page, IReadOnlyList<string> warnings) {
        foreach (string warning in warnings.Take(20)) {
            page.Add(TextBlock.Plain(warning, ThemeToken.Warn));
        }
        ViewParts.AddMore(page, warnings.Count - 20);
    }
}
