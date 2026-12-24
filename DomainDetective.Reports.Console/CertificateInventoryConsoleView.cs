using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;
using ConsoleMonster.Layout;
using ConsoleMonster.Styling;
using ConsoleMonster.Text;
using ConsoleMonster.Widgets;

namespace DomainDetective.Reports.Console;

/// <summary>Draws certificate inventory results in the terminal.</summary>
public static partial class CertificateInventoryConsoleView {
    // The same limit at which the expiry view of the assessment starts to warn.
    private const int UrgentDays = 14;
    private const int MaxNames = 8;
    private const string NoMatch = "No endpoint matches the filter.";

    /// <summary>What the inventory holds, what expires next and who issued it.</summary>
    /// <param name="summary">Inventory summary to draw.</param>
    /// <param name="expiringWithinDays">Window the summary was built with, when known.</param>
    /// <param name="maxRows">Endpoints listed by name.</param>
    public static IWidget Build(CertificateInventorySummary summary, int? expiringWithinDays = null, int maxRows = 20) {
        if (summary == null) throw new ArgumentNullException(nameof(summary));
        int expired = summary.ExpiredEndpointCount;
        int soon = summary.ExpiringSoonEndpointCount;
        int due = expired + soon;
        StatusKind worst = expired > 0 ? StatusKind.Fail : soon > 0 ? StatusKind.Warn : StatusKind.Pass;
        var page = new Rows { Gap = 1 };
        page.Add(new HeaderBar("Certificate inventory") {
            Subtitle = ViewParts.Plural(summary.UniqueEndpointCount, "endpoint"),
            Detail = ViewParts.Plural(summary.SnapshotCount, "snapshot")
        });

        var renew = new Rows { Gap = 1 };
        renew.Add(ViewParts.Figure(ViewParts.Number(due), worst));
        renew.Add(TextBlock.Plain((due == 0 ? "Nothing expires soon" : "to renew") + (expiringWithinDays is int days ? $", {days} day window" : string.Empty)));
        renew.Add(ViewParts.Counts(
            ("Expired", expired, ThemeToken.Fail),
            ("Expiring", soon, ThemeToken.Warn),
            ("Later", Math.Max(0, summary.UniqueEndpointCount - due), ThemeToken.Pass)));
        page.Add(ViewParts.Pair(new Panel(renew, "Renewals"), new Panel(Expiring(summary, maxRows), "Next to expire, days left"), 40));

        var problems = new StatusList()
            .Add("Self-signed", Bad(summary.SelfSignedEndpointCount), ViewParts.Number(summary.SelfSignedEndpointCount))
            .Add("Incomplete chain", Bad(summary.IncompleteChainEndpointCount), ViewParts.Number(summary.IncompleteChainEndpointCount))
            .Add("Not allowed for servers", Bad(summary.MissingServerAuthEndpointCount), ViewParts.Number(summary.MissingServerAuthEndpointCount))
            .Add("Invalid certificate log template", Bad(summary.CtTemplateErrorEndpointCount), ViewParts.Number(summary.CtTemplateErrorEndpointCount))
            .Add("Also usable by clients", StatusKind.Info, ViewParts.Number(summary.ClientAuthEndpointCount))
            .Add("Also usable for email", StatusKind.Info, ViewParts.Number(summary.SecureEmailEndpointCount));
        page.Add(ViewParts.Pair(new Panel(problems, "Endpoints with"), new Panel(ViewParts.Top(summary.ServiceCounts, MaxNames), "Services")));
        page.Add(ViewParts.Pair(new Panel(ViewParts.Top(summary.IssuerCounts, MaxNames), "Issuers"),
            new Panel(ViewParts.Top(summary.RootIssuerCounts, MaxNames), "Roots")));
        return page;
    }

    /// <summary>How many endpoints carry a risk, why, and which to look at first.</summary>
    /// <param name="summary">Risk assessment to draw.</param>
    /// <param name="maxRows">Endpoints listed by name.</param>
    public static IWidget Build(CertificateInventoryRiskSummary summary, int maxRows = 20) {
        if (summary == null) throw new ArgumentNullException(nameof(summary));
        int serious = summary.CriticalCount + summary.HighCount;
        StatusKind worst = serious > 0 ? StatusKind.Fail : summary.MediumCount > 0 ? StatusKind.Warn : StatusKind.Pass;
        var page = new Rows { Gap = 1 };
        page.Add(new HeaderBar("Certificate risk") {
            Subtitle = summary.MatchedEndpointCount == summary.EndpointCount ? ViewParts.Plural(summary.EndpointCount, "endpoint")
                : $"{summary.MatchedEndpointCount} of {ViewParts.Plural(summary.EndpointCount, "endpoint")}",
            Detail = ViewParts.Plural(summary.SnapshotCount, "snapshot")
        });

        var severity = new Rows { Gap = 1 };
        severity.Add(ViewParts.Figure(ViewParts.Number(serious), worst));
        severity.Add(TextBlock.Plain(serious == 1 ? "endpoint at high or critical risk" : "endpoints at high or critical risk"));
        severity.Add(ViewParts.Counts(
            ("Critical", summary.CriticalCount, ThemeToken.Fail),
            ("High", summary.HighCount, ThemeToken.Series4),
            ("Medium", summary.MediumCount, ThemeToken.Warn),
            ("Low", summary.LowCount, ThemeToken.Info),
            ("None", summary.NoRiskCount, ThemeToken.Pass)));
        page.Add(ViewParts.Pair(new Panel(severity, "Severity"), new Panel(Codes(summary.ReasonCounts), "Why, by number of endpoints"), 40));

        var worstFirst = new Rows { Gap = 1 };
        List<CertificateInventoryEndpointRisk> endpoints = summary.Endpoints.OrderByDescending(static e => e.Score).ToList();
        foreach (CertificateInventoryEndpointRisk endpoint in endpoints.Take(maxRows)) {
            StatusKind status = Severity(endpoint.Severity);
            string expiry = endpoint.DaysToExpire is int days ? days < 0 ? $", expired {-days} days ago" : $", {days} days left" : string.Empty;
            worstFirst.Add(ViewParts.Finding(status, $"{endpoint.Host}:{endpoint.Port}", $"{endpoint.Severity} {endpoint.Score}{expiry}",
                string.Join(", ", endpoint.Reasons.Select(Reason))));
        }
        ViewParts.End(worstFirst, Math.Min(maxRows, endpoints.Count), summary.EndpointsTruncatedByMaxEndpoints + Math.Max(0, endpoints.Count - maxRows),
            serious + summary.MediumCount + summary.LowCount == 0 ? "No endpoint carries a risk." : NoMatch);
        page.Add(new Panel(worstFirst, "Look at first"));
        if (summary.ReusedCertificateIdentityCount > 0) {
            page.Add(TextBlock.Plain($"{ViewParts.Plural(summary.ReusedCertificateIdentityCount, "certificate")} shared by {ViewParts.Plural(summary.EndpointsWithReusedCertificateCount, "endpoint")}; the most shared one is on {summary.MaxCertificateReuseEndpointCount}.", ThemeToken.Muted));
        }
        return page;
    }

    /// <summary>What changed between two snapshots, with the old and new value.</summary>
    /// <param name="diff">Comparison to draw.</param>
    /// <param name="maxRows">Endpoints listed by name.</param>
    public static IWidget Build(CertificateInventoryDiffSummary diff, int maxRows = 20) {
        if (diff == null) throw new ArgumentNullException(nameof(diff));
        int changes = diff.AddedCount + diff.RemovedCount + diff.ChangedCount;
        var page = new Rows { Gap = 1 };
        page.Add(new HeaderBar("Certificate changes") {
            Subtitle = $"{ViewParts.Time(diff.PreviousCapturedAtUtc)} to {ViewParts.Time(diff.CurrentCapturedAtUtc)}",
            Detail = $"{diff.PreviousEndpointCount} then, {ViewParts.Plural(diff.CurrentEndpointCount, "endpoint")} now"
        });
        var counts = new Rows { Gap = 1 };
        counts.Add(ViewParts.Figure(ViewParts.Number(changes), changes > 0 ? StatusKind.Info : StatusKind.Pass));
        counts.Add(TextBlock.Plain(changes == 1 ? "endpoint changed" : "endpoints changed"));
        counts.Add(ViewParts.Counts(
            ("Added", diff.AddedCount, ThemeToken.Pass),
            ("Changed", diff.ChangedCount, ThemeToken.Warn),
            ("Removed", diff.RemovedCount, ThemeToken.Fail),
            ("Same", diff.UnchangedCount, ThemeToken.Muted)));

        var list = new Rows { Gap = 1 };
        List<CertificateInventoryEndpointDiff> shown = diff.Endpoints.OrderBy(static e => e.Status == "Unchanged").ToList(); // Unchanged ones are only there when asked for.
        foreach (CertificateInventoryEndpointDiff endpoint in shown.Take(maxRows)) {
            StatusKind status = endpoint.Status switch { "Added" => StatusKind.Pass, "Removed" => StatusKind.Fail, "Unchanged" => StatusKind.Skip, _ => StatusKind.Warn };
            list.Add(ViewParts.Finding(status, $"{endpoint.Host}:{endpoint.Port}", $"{endpoint.Status}, {Place(endpoint.CurrentService ?? endpoint.PreviousService, endpoint.ProbeVantage)}", Describe(endpoint)));
        }
        ViewParts.End(list, Math.Min(maxRows, shown.Count), diff.EndpointsTruncatedByMaxEndpoints + Math.Max(0, shown.Count - maxRows),
            changes == 0 ? "Both snapshots hold the same certificates." : NoMatch);
        page.Add(ViewParts.Pair(new Panel(counts, "Overall"), new Panel(list, "What changed"), 40));
        Warnings(page, diff.Warnings);
        return page;
    }

    private static string Describe(CertificateInventoryEndpointDiff endpoint) {
        if (endpoint.Status != "Changed") {
            return $"{endpoint.CurrentIssuer ?? endpoint.PreviousIssuer}, expires {ViewParts.Date(endpoint.CurrentNotAfterUtc ?? endpoint.PreviousNotAfterUtc)}";
        }
        var changes = new List<string>();
        void Add(string name, string? before, string? after) {
            if (!string.Equals(before, after, StringComparison.OrdinalIgnoreCase)) {
                changes.Add($"{name}: {before ?? "-"} → {after ?? "-"}");
            }
        }
        static string? YesNo(bool? value) => value is bool known ? known ? "yes" : "no" : null;
        if (!string.Equals(endpoint.PreviousThumbprint, endpoint.CurrentThumbprint, StringComparison.OrdinalIgnoreCase)) {
            changes.Add("new certificate");
        }
        Add("expires", ViewParts.Date(endpoint.PreviousNotAfterUtc), ViewParts.Date(endpoint.CurrentNotAfterUtc));
        Add("issuer", endpoint.PreviousIssuer, endpoint.CurrentIssuer);
        Add("root", endpoint.PreviousRoot, endpoint.CurrentRoot);
        Add("service", endpoint.PreviousService, endpoint.CurrentService);
        Add("valid", YesNo(endpoint.PreviousValid), YesNo(endpoint.CurrentValid));
        Add("complete chain", YesNo(endpoint.PreviousChainComplete), YesNo(endpoint.CurrentChainComplete));
        Add("name matches", YesNo(endpoint.PreviousHostnameMatch), YesNo(endpoint.CurrentHostnameMatch));
        return changes.Count > 0 ? string.Join("\n", changes) : string.Join(", ", endpoint.ChangeReasons);
    }

    private static IWidget Expiring(CertificateInventorySummary summary, int maxRows) {
        // Expired endpoints are only counted, so the list holds what can still be renewed in time.
        List<CertificateExpiringEndpoint> endpoints = summary.ExpiringSoon;
        if (endpoints.Count == 0 && summary.ExpiringSoonEndpointCount > 0) {
            var hidden = new Rows();
            ViewParts.End(hidden, 0, summary.ExpiringSoonEndpointCount, NoMatch);
            return hidden;
        }
        if (endpoints.Count == 0) {
            return TextBlock.Plain(summary.ExpiredEndpointCount > 0 ? "Nothing else is close to expiry." : "No certificate is close to expiry.", ThemeToken.Muted);
        }
        var bars = new BarChart();
        foreach (CertificateExpiringEndpoint endpoint in endpoints.OrderBy(static e => e.DaysToExpire).Take(maxRows)) {
            int days = endpoint.DaysToExpire;
            bars.Add(RichText.Plain($"{endpoint.Host}:{endpoint.Port}"), days, days <= UrgentDays ? ThemeToken.Warn : ThemeToken.Pass);
        }
        var rows = new Rows(bars) { Gap = 1 };
        ViewParts.AddMore(rows, summary.ExpiringSoonEndpointCount - Math.Min(maxRows, endpoints.Count));
        rows.Add(TextBlock.Plain($"amber: {UrgentDays} days or less", ThemeToken.Muted));
        return rows;
    }

    /// <summary>The service, and the place it was checked from when that was named.</summary>
    private static string Place(string? service, string vantage) =>
        (service ?? "-") + (string.Equals(vantage, "default", StringComparison.OrdinalIgnoreCase) ? string.Empty : $" from {vantage}");

    /// <summary>A risk reason in words. The codes stay in JSON and CSV.</summary>
    private static string Reason(string code) => code switch {
        "EndpointUnreachable" => "Not reachable",
        "CertificateNotYetValid" => "Not valid yet",
        "CertificateExpired" => "Expired",
        "CertificateExpiringCritical" => "Expires very soon",
        "CertificateExpiringSoon" => "Expires soon",
        "CertificateValidationFailed" => "Not trusted",
        "ChainIncomplete" => "Incomplete chain",
        "RevocationStatusUnknown" => "Revocation not checked",
        "HostnameMismatch" => "Wrong host name",
        "MissingServerAuthEku" => "Not allowed for servers",
        "SelfSignedCertificate" => "Self-signed",
        "WeakKey" => "Weak key",
        "Sha1Signature" => "SHA-1 signature",
        "UnknownAuthority" => "Unknown issuer",
        "CtNotObserved" => "Not in certificate logs",
        _ => Words(code)
    };

    /// <summary>Splits a code such as <c>UnknownRootAuthority</c> into words.</summary>
    private static string Words(string code) {
        var text = new StringBuilder(code.Length + 8);
        for (int index = 0; index < code.Length; index++) {
            bool startsWord = index > 0 && char.IsUpper(code[index]) && char.IsLower(code[index - 1]);
            text.Append(startsWord ? " " : string.Empty).Append(startsWord ? char.ToLowerInvariant(code[index]) : code[index]);
        }
        return text.ToString();
    }

    private static StatusKind Bad(int count) => count > 0 ? StatusKind.Warn : StatusKind.Pass;
}
