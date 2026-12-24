using System;
using System.Collections.Generic;
using System.Linq;

namespace DomainDetective.Views;

/// <summary>Keeps failed DNS lookups from reading as missing records in the overviews.</summary>
internal sealed class OverviewQueryFailures {
    private static readonly Dictionary<string, HealthCheckType> _checksByKey = new(StringComparer.Ordinal) {
        ["dkim"] = HealthCheckType.DKIM,
        ["mx"] = HealthCheckType.MX,
        ["mta-sts"] = HealthCheckType.MTASTS,
        ["tls-rpt"] = HealthCheckType.TLSRPT,
        ["bimi"] = HealthCheckType.BIMI,
        ["caa"] = HealthCheckType.CAA,
        ["soa"] = HealthCheckType.SOA,
        ["dnsbl"] = HealthCheckType.DNSBL
    };
    private readonly HashSet<string> _failed;

    internal OverviewQueryFailures(IEnumerable<Assessment> assessments) {
        _failed = new HashSet<string>(assessments
            .Where(static assessment => assessment.Code == "Verification.Check.Failed" && assessment.Category != null)
            .Select(static assessment => assessment.Category!), StringComparer.Ordinal);
    }

    /// <summary>Whether the overviews can show a failed lookup of this check.</summary>
    internal static bool Covers(HealthCheckType check) => _checksByKey.ContainsValue(check);

    internal bool Contains(HealthCheckType check) => _failed.Contains(check.ToString());

    /// <summary>Drops the empty evidence of a check whose lookup failed.</summary>
    internal T? Evidence<T>(HealthCheckType check, T evidence) where T : class => Contains(check) ? null : evidence;

    internal AggregateCheckStatusInfo[] Apply(AggregateCheckStatusInfo[] statuses) {
        foreach (var status in statuses) {
            if (_checksByKey.TryGetValue(status.Key, out var check) && Contains(check)) {
                status.State = AggregateCheckState.Warning;
                status.Value = "Query failed";
                status.Detail = $"DNS lookup failed; {status.Label} status was not established.";
            }
        }
        return statuses;
    }
}

/// <summary>Defines values for aggregate check state.</summary>
public enum AggregateCheckState {
    /// <summary>Provides aggregate check status info functionality.</summary>
    Unknown = 0,
    /// <summary>Provides aggregate check status info functionality.</summary>
    Pass = 1,
    /// <summary>Provides aggregate check status info functionality.</summary>
    Warning = 2,
    /// <summary>Provides aggregate check status info functionality.</summary>
    Fail = 3,
    /// <summary>Provides aggregate check status info functionality.</summary>
    Info = 4
}

/// <summary>Provides aggregate check status info functionality.</summary>
public sealed class AggregateCheckStatusInfo {
    /// <summary>Gets or sets the key value.</summary>
    public string Key { get; set; } = string.Empty;
    /// <summary>Gets or sets the label value.</summary>
    public string Label { get; set; } = string.Empty;
    /// <summary>Gets or sets the state value.</summary>
    public AggregateCheckState State { get; set; }
    /// <summary>Gets or sets the value value.</summary>
    public string Value { get; set; } = string.Empty;
    /// <summary>Gets or sets the detail value.</summary>
    public string Detail { get; set; } = string.Empty;
}
