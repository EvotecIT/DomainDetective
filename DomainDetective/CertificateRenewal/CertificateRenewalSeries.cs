using System;
using System.Collections.Generic;
using System.Globalization;

namespace DomainDetective;

/// <summary>
/// One certificate series (the certificates issued for one name over time), how it is renewed and what the shrinking
/// certificate lifetimes mean for it.
/// </summary>
public sealed class CertificateRenewalSeries {
    /// <summary>The name the series is issued for.</summary>
    public string Name { get; set; } = string.Empty;

    /// <summary>The domain it was found under, when known.</summary>
    public string? Domain { get; set; }

    /// <summary>How the series is renewed.</summary>
    public CertificateRenewalCadence Cadence { get; set; }

    /// <summary>Why, in one sentence, such as "Renewed every 364 days, 9 days before expiry".</summary>
    public string Reason { get; set; } = string.Empty;

    /// <summary>Issuer organisation of the newest certificate, such as "Let's Encrypt" or "DigiCert".</summary>
    public string Issuer { get; set; } = string.Empty;

    /// <summary>Issuer organisations over the series' history, newest first.</summary>
    public IReadOnlyList<string> Issuers { get; set; } = Array.Empty<string>();

    /// <summary>Certificates in the series.</summary>
    public int CertificateCount { get; set; }

    /// <summary>Renewals: issuances after grouping those issued together.</summary>
    public int RenewalCount { get; set; }

    /// <summary>First issuance.</summary>
    public DateTimeOffset? FirstIssuedUtc { get; set; }

    /// <summary>Newest issuance.</summary>
    public DateTimeOffset? LastIssuedUtc { get; set; }

    /// <summary>Expiry of the newest certificate: when the next renewal is due at the latest.</summary>
    public DateTimeOffset? NextExpiryUtc { get; set; }

    /// <summary>Median days between renewals; null with fewer than two renewals.</summary>
    public double? MedianIntervalDays { get; set; }

    /// <summary>Days between the last two renewals.</summary>
    public double? LastIntervalDays { get; set; }

    /// <summary>Median validity of the certificates, in days.</summary>
    public double? MedianValidityDays { get; set; }

    /// <summary>Validity of the newest certificate, in days.</summary>
    public double? LastValidityDays { get; set; }

    /// <summary>Median days left on the previous certificate at each renewal; negative when renewals came after expiry.</summary>
    public double? MedianDaysBeforeExpiry { get; set; }

    /// <summary>Renewals that came after the previous certificate had expired.</summary>
    public int LapsedRenewals { get; set; }

    /// <summary>Renewals a year at the observed interval.</summary>
    public double? ObservedRenewalsPerYear => MedianIntervalDays is > 0 ? Math.Round(365.25 / MedianIntervalDays.Value, 1) : null;

    /// <summary>The next lifetime step and the renewals it needs, when one is still ahead.</summary>
    public CertificateLifetimeStep? NextStep { get; set; }

    /// <summary>Every lifetime step still ahead, soonest first.</summary>
    public IReadOnlyList<CertificateLifetimeStep> UpcomingSteps { get; set; } = Array.Empty<CertificateLifetimeStep>();

    /// <summary>Renewals a year the series needs at the next lifetime step, or at the current one once the schedule is complete.</summary>
    public int RenewalsPerYearAtNextStep { get; set; }

    /// <summary>
    /// Whether the certificate that replaces the current one must be shorter-lived than it: the limit in effect when the
    /// replacement is issued (the current expiry, or <paramref name="whenUtc"/> once that has passed) is below its validity.
    /// </summary>
    /// <param name="whenUtc">The time of the analysis.</param>
    public bool NextRenewalUnderShorterLimit(DateTimeOffset whenUtc) => NextExpiryUtc is { } expiry && LastValidityDays is { } validity
        && CertificateLifetimeSchedule.At(expiry > whenUtc ? expiry : whenUtc).MaximumValidityDays < Math.Round(validity);

    /// <summary>The cadence as people read it, such as "every 364 days" or "every 60 days".</summary>
    public string CadenceText => MedianIntervalDays.HasValue
        ? "every " + Math.Round(MedianIntervalDays.Value).ToString("N0", CultureInfo.InvariantCulture) + " days"
        : "not enough history";

    /// <inheritdoc />
    public override string ToString() => $"{Name}: {Cadence} ({CadenceText})";
}
