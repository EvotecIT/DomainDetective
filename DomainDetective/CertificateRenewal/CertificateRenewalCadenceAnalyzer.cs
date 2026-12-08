using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;

namespace DomainDetective;

/// <summary>
/// Classifies certificate series by how they are renewed, from their issuance history alone: the intervals between
/// renewals, how much lifetime was left at each one, and how regular they are. The issuer never decides the verdict, so
/// a CA known for ACME is still reported as manual when its certificates are renewed by hand.
/// </summary>
public static class CertificateRenewalCadenceAnalyzer {
    /// <summary>Groups <paramref name="issuances"/> into series by name and classifies each one.</summary>
    /// <param name="issuances">Issued certificates, in any order. Entries without a name or an issuance date are ignored.</param>
    /// <param name="nowUtc">The moment the analysis describes; decides which series are retired and which lifetime steps are ahead.</param>
    /// <param name="options">Thresholds; <see cref="CertificateRenewalCadenceOptions.Default"/> when null.</param>
    public static IReadOnlyList<CertificateRenewalSeries> Analyze(IEnumerable<CertificateIssuance> issuances, DateTimeOffset nowUtc, CertificateRenewalCadenceOptions? options = null) {
        if (issuances == null) throw new ArgumentNullException(nameof(issuances));
        options ??= CertificateRenewalCadenceOptions.Default;
        IReadOnlyList<CertificateLifetimeStep> upcoming = CertificateLifetimeSchedule.Upcoming(nowUtc);
        CertificateLifetimeStep nextOrCurrent = upcoming.Count > 0 ? upcoming[0] : CertificateLifetimeSchedule.At(nowUtc);

        var result = new List<CertificateRenewalSeries>();
        foreach (IGrouping<string, CertificateIssuance> group in issuances
                     .Where(static issuance => issuance != null && issuance.IssuedUtc.HasValue && !string.IsNullOrWhiteSpace(issuance.Name))
                     .GroupBy(static issuance => SeriesKey(issuance), StringComparer.Ordinal)) {
            CertificateRenewalSeries? series = AnalyzeSeries(group.ToList(), nowUtc, options);
            if (series == null) continue;
            series.UpcomingSteps = upcoming;
            series.NextStep = upcoming.Count > 0 ? upcoming[0] : null;
            series.RenewalsPerYearAtNextStep = nextOrCurrent.MinimumRenewalsPerYear;
            result.Add(series);
        }
        return result
            .OrderBy(static series => series.Domain ?? string.Empty, StringComparer.OrdinalIgnoreCase)
            .ThenBy(static series => series.Name, StringComparer.OrdinalIgnoreCase)
            .ToList();
    }

    /// <summary>Series key: the name, lower case, without a trailing dot, within its domain.</summary>
    internal static string SeriesKey(CertificateIssuance issuance)
        => (issuance.Domain ?? string.Empty).Trim().TrimEnd('.').ToLowerInvariant() + "|" + NormalizeName(issuance.Name);

    private static string NormalizeName(string name) => name.Trim().TrimEnd('.').ToLowerInvariant();

    private static CertificateRenewalSeries? AnalyzeSeries(List<CertificateIssuance> issuances, DateTimeOffset nowUtc, CertificateRenewalCadenceOptions options) {
        List<Renewal> renewals = GroupRenewals(issuances, options.SameRenewalWindowDays);
        Renewal newest = renewals[renewals.Count - 1];
        // The newest certificate's expiry, even when an older, longer-lived one would outlast it.
        DateTimeOffset? newestExpiry = newest.NotAfterUtc ?? renewals.Where(static r => r.NotAfterUtc.HasValue).Select(static r => r.NotAfterUtc).Max();
        if (newestExpiry.HasValue && (nowUtc - newestExpiry.Value).TotalDays > options.RetiredAfterDays) {
            return null;
        }

        var intervals = new List<double>();
        var leads = new List<double>();
        var leadFractions = new List<double>();
        int lapsed = 0;
        for (int index = 1; index < renewals.Count; index++) {
            Renewal previous = renewals[index - 1];
            Renewal current = renewals[index];
            intervals.Add((current.IssuedUtc - previous.IssuedUtc).TotalDays);
            if (previous.NotAfterUtc.HasValue) {
                double lead = (previous.NotAfterUtc.Value - current.IssuedUtc).TotalDays;
                leads.Add(lead);
                if (lead < 0) lapsed++;
                if (previous.ValidityDays is > 0) leadFractions.Add(lead / previous.ValidityDays.Value);
            }
        }

        var validities = renewals.Where(static r => r.ValidityDays.HasValue).Select(static r => r.ValidityDays!.Value).ToList();
        var issuers = renewals
            .AsEnumerable()
            .Reverse()
            .Select(static r => r.Issuer)
            .Where(static issuer => issuer.Length > 0)
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToList();

        var series = new CertificateRenewalSeries {
            Name = NormalizeName(issuances[0].Name),
            Domain = string.IsNullOrWhiteSpace(issuances[0].Domain) ? null : issuances[0].Domain!.Trim().TrimEnd('.').ToLowerInvariant(),
            Issuer = newest.Issuer,
            Issuers = issuers,
            CertificateCount = issuances.Count,
            RenewalCount = renewals.Count,
            FirstIssuedUtc = renewals[0].IssuedUtc,
            LastIssuedUtc = newest.IssuedUtc,
            NextExpiryUtc = newestExpiry,
            MedianIntervalDays = Median(intervals),
            LastIntervalDays = intervals.Count > 0 ? intervals[intervals.Count - 1] : null,
            MedianValidityDays = Median(validities),
            LastValidityDays = newest.ValidityDays,
            MedianDaysBeforeExpiry = Median(leads),
            LapsedRenewals = lapsed
        };
        series.Cadence = Classify(series, intervals, Median(leadFractions), options, out string reason);
        series.Reason = reason;
        return series;
    }

    private static CertificateRenewalCadence Classify(CertificateRenewalSeries series, List<double> intervals, double? leadFraction, CertificateRenewalCadenceOptions options, out string reason) {
        if (series.RenewalCount < Math.Max(2, options.MinimumRenewals) || series.MedianIntervalDays is not { } median) {
            reason = series.RenewalCount == 1
                ? "Issued once so far"
                : $"Only {series.RenewalCount} renewals so far; {Math.Max(2, options.MinimumRenewals)} are needed to see a pattern";
            return CertificateRenewalCadence.InsufficientHistory;
        }

        string every = "Renewed every " + Days(median);
        string before = series.MedianDaysBeforeExpiry is { } daysLeft
            ? daysLeft < 0 ? $", {Days(-daysLeft)} after the previous certificate expired" : $", {Days(daysLeft)} before expiry"
            : string.Empty;

        double spread = median <= 0 ? double.PositiveInfinity : Median(intervals.Select(interval => Math.Abs(interval - median)).ToList())!.Value / median;
        if (spread > options.IrregularIntervalSpread) {
            reason = $"Renewal intervals vary from {Days(intervals.Min())} to {Days(intervals.Max())}";
            return CertificateRenewalCadence.Irregular;
        }
        if (leadFraction.HasValue && leadFraction.Value < options.NearExpiryLeadFraction) {
            reason = every + before;
            return CertificateRenewalCadence.Manual;
        }
        if (median >= options.ManualMinimumIntervalDays) {
            reason = every + before;
            return CertificateRenewalCadence.Manual;
        }
        if (median <= options.AutomatedMaximumIntervalDays || (leadFraction.HasValue && leadFraction.Value >= options.AutomatedMinimumLeadFraction)) {
            reason = every + before;
            return CertificateRenewalCadence.Automated;
        }
        reason = every + before + ", between the automated and manual patterns";
        return CertificateRenewalCadence.Irregular;
    }

    // Issuances within the window are one renewal: they share the earliest issuance date and the latest expiry.
    private static List<Renewal> GroupRenewals(List<CertificateIssuance> issuances, double windowDays) {
        var renewals = new List<Renewal>();
        foreach (CertificateIssuance issuance in issuances.OrderBy(static issuance => issuance.IssuedUtc!.Value)) {
            DateTimeOffset issued = issuance.IssuedUtc!.Value;
            Renewal? last = renewals.Count > 0 ? renewals[renewals.Count - 1] : null;
            if (last != null && (issued - last.IssuedUtc).TotalDays <= windowDays) {
                last.Add(issuance);
                continue;
            }
            var renewal = new Renewal(issued);
            renewal.Add(issuance);
            renewals.Add(renewal);
        }
        return renewals;
    }

    private static double? Median(IEnumerable<double> source) {
        var values = source.ToList();
        if (values.Count == 0) return null;
        values.Sort();
        int middle = values.Count / 2;
        return values.Count % 2 == 1 ? values[middle] : (values[middle - 1] + values[middle]) / 2;
    }

    private static string Days(double days) {
        long rounded = (long)Math.Round(days);
        return rounded == 1 ? "1 day" : rounded.ToString("N0", CultureInfo.InvariantCulture) + " days";
    }

    private sealed class Renewal {
        public Renewal(DateTimeOffset issuedUtc) {
            IssuedUtc = issuedUtc;
        }

        public DateTimeOffset IssuedUtc { get; }
        public DateTimeOffset? NotAfterUtc { get; private set; }
        public string Issuer { get; private set; } = string.Empty;

        // The longest single certificate in the renewal, not the span from the first issuance to the last expiry.
        public double? ValidityDays { get; private set; }

        public void Add(CertificateIssuance issuance) {
            if (issuance.NotAfterUtc.HasValue && issuance.IssuedUtc.HasValue) {
                double validity = (issuance.NotAfterUtc.Value - issuance.IssuedUtc.Value).TotalDays;
                if (!ValidityDays.HasValue || validity > ValidityDays.Value) ValidityDays = validity;
            }
            if (issuance.NotAfterUtc.HasValue && (!NotAfterUtc.HasValue || issuance.NotAfterUtc.Value > NotAfterUtc.Value)) {
                NotAfterUtc = issuance.NotAfterUtc;
            }
            if (!string.IsNullOrWhiteSpace(issuance.Issuer)) {
                Issuer = DomainDetective.Profiles.DomainRiskProfileEvaluator.IssuerName(issuance.Issuer);
            }
        }
    }
}
