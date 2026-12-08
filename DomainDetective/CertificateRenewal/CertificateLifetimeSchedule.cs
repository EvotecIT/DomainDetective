using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;

namespace DomainDetective;

/// <summary>One step of the maximum validity period for publicly trusted TLS server certificates.</summary>
public sealed class CertificateLifetimeStep {
    /// <summary>Creates a step.</summary>
    /// <param name="effectiveUtc">Certificates issued on or after this day are limited to <paramref name="maximumValidityDays"/>.</param>
    /// <param name="maximumValidityDays">Longest validity period a certificate issued from that day may have.</param>
    public CertificateLifetimeStep(DateTime effectiveUtc, int maximumValidityDays) {
        if (maximumValidityDays <= 0) throw new ArgumentOutOfRangeException(nameof(maximumValidityDays));
        EffectiveUtc = DateTime.SpecifyKind(effectiveUtc.Date, DateTimeKind.Utc);
        MaximumValidityDays = maximumValidityDays;
    }

    /// <summary>Certificates issued on or after this day (UTC) are limited to <see cref="MaximumValidityDays"/>.</summary>
    public DateTime EffectiveUtc { get; }

    /// <summary>Longest validity period, in days, of a certificate issued from <see cref="EffectiveUtc"/>.</summary>
    public int MaximumValidityDays { get; }

    /// <summary>
    /// The fewest renewals a year a certificate needs at this lifetime: a year divided by the maximum validity, rounded
    /// up, because each certificate has to be replaced before it expires.
    /// </summary>
    public int MinimumRenewalsPerYear => (int)Math.Ceiling(365.25 / MaximumValidityDays);

    /// <summary>The day as reports print it.</summary>
    public string EffectiveText => EffectiveUtc.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture);

    /// <inheritdoc />
    public override string ToString() => $"{MaximumValidityDays} days from {EffectiveText}";
}

/// <summary>
/// The CA/Browser Forum schedule that shortens the maximum validity of publicly trusted TLS server certificates
/// (Baseline Requirements section 6.3.2, introduced by ballot SC-081v3). The dates, the lifetimes and every sentence
/// reports print about the schedule live here.
/// </summary>
public static class CertificateLifetimeSchedule {
    /// <summary>Where the schedule comes from, as reports cite it.</summary>
    public const string Source = "CA/Browser Forum Baseline Requirements 6.3.2 (ballot SC-081v3)";

    /// <summary>Link to the ballot.</summary>
    public const string SourceUrl = "https://cabforum.org/2025/04/11/ballot-sc081v3-introduce-schedule-of-reducing-validity-and-data-reuse-periods/";

    /// <summary>
    /// Every step, oldest first. The first one has no start date in the requirements; it is dated to the 398-day limit
    /// that applied before the schedule began.
    /// </summary>
    public static IReadOnlyList<CertificateLifetimeStep> Steps { get; } = new[] {
        new CertificateLifetimeStep(new DateTime(2020, 9, 1, 0, 0, 0, DateTimeKind.Utc), 398),
        new CertificateLifetimeStep(new DateTime(2026, 3, 15, 0, 0, 0, DateTimeKind.Utc), 200),
        new CertificateLifetimeStep(new DateTime(2027, 3, 15, 0, 0, 0, DateTimeKind.Utc), 100),
        new CertificateLifetimeStep(new DateTime(2029, 3, 15, 0, 0, 0, DateTimeKind.Utc), 47)
    };

    /// <summary>The step that limits a certificate issued at <paramref name="whenUtc"/>.</summary>
    public static CertificateLifetimeStep At(DateTimeOffset whenUtc) {
        CertificateLifetimeStep current = Steps[0];
        foreach (CertificateLifetimeStep step in Steps) {
            if (step.EffectiveUtc <= whenUtc.UtcDateTime) current = step;
        }
        return current;
    }

    /// <summary>The steps that start after <paramref name="whenUtc"/>, soonest first.</summary>
    public static IReadOnlyList<CertificateLifetimeStep> Upcoming(DateTimeOffset whenUtc)
        => Steps.Where(step => step.EffectiveUtc > whenUtc.UtcDateTime).ToList();

    /// <summary>The next step after <paramref name="whenUtc"/>, or null once the last one is in effect.</summary>
    public static CertificateLifetimeStep? Next(DateTimeOffset whenUtc)
        => Steps.FirstOrDefault(step => step.EffectiveUtc > whenUtc.UtcDateTime);

    /// <summary>
    /// The limit the replacements of these certificates fall under: the step in effect when the last of them expires,
    /// or at <paramref name="whenUtc"/> when that is later. Null when none has an expiry.
    /// </summary>
    /// <param name="series">Series whose current certificates will be replaced.</param>
    /// <param name="whenUtc">The analysis date.</param>
    public static CertificateLifetimeStep? ForReplacements(IEnumerable<CertificateRenewalSeries> series, DateTimeOffset whenUtc) {
        DateTimeOffset? last = series.Where(static s => s.NextExpiryUtc.HasValue).Select(static s => s.NextExpiryUtc).Max();
        return last.HasValue ? At(last.Value > whenUtc ? last.Value : whenUtc) : null;
    }

    /// <summary>
    /// What the schedule means for a certificate renewed by hand, from <paramref name="whenUtc"/> on, such as
    /// "Public TLS certificates now last at most 200 days. From 2027-03-15 the limit is 100 days (at least 4 renewals a year), from 2029-03-15 47 days (at least 8)."
    /// </summary>
    public static string Impact(DateTimeOffset whenUtc) {
        CertificateLifetimeStep current = At(whenUtc);
        IReadOnlyList<CertificateLifetimeStep> upcoming = Upcoming(whenUtc);
        string now = $"Public TLS certificates now last at most {current.MaximumValidityDays} days";
        if (upcoming.Count == 0) {
            return now + $", so each one needs at least {current.MinimumRenewalsPerYear} renewals a year.";
        }
        var parts = new List<string>();
        for (int index = 0; index < upcoming.Count; index++) {
            CertificateLifetimeStep step = upcoming[index];
            parts.Add(index == 0
                ? $"from {step.EffectiveText} the limit is {step.MaximumValidityDays} days (at least {step.MinimumRenewalsPerYear} renewals a year)"
                : $"from {step.EffectiveText} {step.MaximumValidityDays} days (at least {step.MinimumRenewalsPerYear})");
        }
        string joined = string.Join(", ", parts);
        return $"{now}. {char.ToUpperInvariant(joined[0])}{joined.Substring(1)}.";
    }

    /// <summary>What the owner of a certificate renewed by hand has to do, given the next step after <paramref name="whenUtc"/>.</summary>
    /// <param name="whenUtc">The analysis date.</param>
    /// <param name="reductionInEffect">True when some replacement certificate already falls under a shorter limit that has taken effect, so there is no later deadline.</param>
    public static string OwnerAction(DateTimeOffset whenUtc, bool reductionInEffect = false) {
        CertificateLifetimeStep? next = Next(whenUtc);
        string deadline = next == null || reductionInEffect ? "now" : "before " + next.EffectiveText;
        return $"Automate these renewals {deadline}: use ACME (or your CA's automation) on the server, load balancer or hosting panel that serves each name, " +
            "and confirm the next certificate in each series arrives without anyone requesting it.";
    }
}
