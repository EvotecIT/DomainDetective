using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;

namespace DomainDetective;

/// <summary>
/// Certificate series across one or more domains by how they are renewed, with the manual ones grouped by issuer and
/// by domain, and what the next certificate lifetime step means for them.
/// </summary>
public sealed class CertificateRenewalSummary {
    /// <summary>Every series in use, manual ones first.</summary>
    public IReadOnlyList<CertificateRenewalSeries> Series { get; set; } = Array.Empty<CertificateRenewalSeries>();

    /// <summary>Series renewed by hand.</summary>
    public IReadOnlyList<CertificateRenewalSeries> ManualSeries { get; set; } = Array.Empty<CertificateRenewalSeries>();

    /// <summary>Series in use.</summary>
    public int Total => Series.Count;

    /// <summary>Series renewed by hand.</summary>
    public int Manual => ManualSeries.Count;

    /// <summary>Series renewed automatically.</summary>
    public int Automated { get; set; }

    /// <summary>Series renewed too unevenly to classify.</summary>
    public int Irregular { get; set; }

    /// <summary>Series with too little history to classify.</summary>
    public int InsufficientHistory { get; set; }

    /// <summary>Domains with at least one series.</summary>
    public int Domains { get; set; }

    /// <summary>The next lifetime step after the analysis date, or null once the schedule is complete.</summary>
    public CertificateLifetimeStep? NextStep { get; set; }

    /// <summary>The step in effect at the analysis date.</summary>
    public CertificateLifetimeStep CurrentStep { get; set; } = CertificateLifetimeSchedule.Steps[0];

    /// <summary>Manual series by issuer organisation, largest group first.</summary>
    public IReadOnlyList<CertificateRenewalGroup> ByIssuer { get; set; } = Array.Empty<CertificateRenewalGroup>();

    /// <summary>Manual series by domain, largest group first.</summary>
    public IReadOnlyList<CertificateRenewalGroup> ByDomain { get; set; } = Array.Empty<CertificateRenewalGroup>();

    /// <summary>What the lifetime schedule means for hand renewals, from the analysis date.</summary>
    public string Impact { get; set; } = string.Empty;

    /// <summary>What to do about the manual series.</summary>
    public string OwnerAction { get; set; } = string.Empty;

    /// <summary>True when some domain's CT history was capped or partial, so a series may have more renewals than shown.</summary>
    public bool HistoryPartial { get; set; }

    /// <summary>
    /// The answer in one line, such as "12 of 40 certificate series are renewed by hand". A definite "none" counts only
    /// classified series; those without enough history are reported separately.
    /// </summary>
    public string Headline {
        get {
            if (Manual > 0) {
                return $"{N(Manual)} of {N(Total)} certificate {(Total == 1 ? "series is" : "series are")} renewed by hand";
            }
            int classified = Total - InsufficientHistory;
            if (Total == 0) return "No certificate series in use were found in certificate transparency";
            if (classified == 0) {
                return $"None of {N(Total)} certificate series has enough history to tell how it is renewed";
            }
            return $"None of {N(classified)} classified certificate series is renewed by hand";
        }
    }

    /// <summary>Summarizes classified series.</summary>
    /// <param name="series">Series from <see cref="CertificateRenewalCadenceAnalyzer.Analyze"/>, for one or many domains.</param>
    /// <param name="nowUtc">The analysis date, which decides the current and next lifetime steps.</param>
    public static CertificateRenewalSummary Summarize(IEnumerable<CertificateRenewalSeries> series, DateTimeOffset nowUtc) {
        if (series == null) throw new ArgumentNullException(nameof(series));
        var all = series.Where(static s => s != null).ToList();
        var manual = all
            .Where(static s => s.Cadence == CertificateRenewalCadence.Manual)
            .OrderBy(static s => s.NextExpiryUtc ?? DateTimeOffset.MaxValue)
            .ThenBy(static s => s.Name, StringComparer.OrdinalIgnoreCase)
            .ToList();
        return new CertificateRenewalSummary {
            Series = manual.Concat(all
                    .Where(static s => s.Cadence != CertificateRenewalCadence.Manual)
                    .OrderBy(static s => s.Cadence)
                    .ThenBy(static s => s.Domain ?? string.Empty, StringComparer.OrdinalIgnoreCase)
                    .ThenBy(static s => s.Name, StringComparer.OrdinalIgnoreCase))
                .ToList(),
            ManualSeries = manual,
            Automated = all.Count(static s => s.Cadence == CertificateRenewalCadence.Automated),
            Irregular = all.Count(static s => s.Cadence == CertificateRenewalCadence.Irregular),
            InsufficientHistory = all.Count(static s => s.Cadence == CertificateRenewalCadence.InsufficientHistory),
            Domains = all.Select(static s => s.Domain ?? string.Empty).Distinct(StringComparer.OrdinalIgnoreCase).Count(),
            NextStep = CertificateLifetimeSchedule.Next(nowUtc),
            CurrentStep = CertificateLifetimeSchedule.At(nowUtc),
            ByIssuer = Group(manual, static s => s.Issuer.Length == 0 ? "Unknown issuer" : s.Issuer),
            ByDomain = Group(manual, static s => s.Domain ?? "Unknown domain"),
            Impact = CertificateLifetimeSchedule.Impact(nowUtc),
            // "Now" when today's limit is already shorter than a manual certificate it has to replace.
            OwnerAction = CertificateLifetimeSchedule.OwnerAction(nowUtc, manual.Any(s => s.LastValidityDays is { } validity
                && CertificateLifetimeSchedule.At(nowUtc).MaximumValidityDays < Math.Round(validity)))
        };
    }

    /// <summary>Domains with the most manual series as one line, such as "a.example 3 · b.example 1 · and 12 more domains".</summary>
    /// <param name="groups">Groups from <see cref="ByDomain"/>.</param>
    /// <param name="take">Domains to name before the rest are counted.</param>
    public static string DomainLine(IReadOnlyList<CertificateRenewalGroup> groups, int take) {
        if (groups == null) throw new ArgumentNullException(nameof(groups));
        var parts = groups.Take(Math.Max(1, take)).Select(static group => $"{group.Name} {N(group.Series.Count)}").ToList();
        if (groups.Count > parts.Count) parts.Add($"and {N(groups.Count - parts.Count)} more domains");
        return string.Join(" · ", parts);
    }

    private static IReadOnlyList<CertificateRenewalGroup> Group(List<CertificateRenewalSeries> manual, Func<CertificateRenewalSeries, string> key)
        => manual
            .GroupBy(key, StringComparer.OrdinalIgnoreCase)
            .Select(static group => new CertificateRenewalGroup {
                Name = group.Key,
                Series = group.OrderBy(static s => s.Name, StringComparer.OrdinalIgnoreCase).ToList()
            })
            .OrderByDescending(static group => group.Series.Count)
            .ThenBy(static group => group.Name, StringComparer.OrdinalIgnoreCase)
            .ToList();

    private static string N(int value) => value.ToString("N0", CultureInfo.InvariantCulture);
}

/// <summary>Manual certificate series that share an issuer or a domain.</summary>
public sealed class CertificateRenewalGroup {
    /// <summary>Issuer organisation or domain.</summary>
    public string Name { get; set; } = string.Empty;

    /// <summary>The series, by name.</summary>
    public IReadOnlyList<CertificateRenewalSeries> Series { get; set; } = Array.Empty<CertificateRenewalSeries>();
}
