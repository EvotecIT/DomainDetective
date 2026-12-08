using System;

namespace DomainDetective.Views;

/// <summary>One certificate series and how it is renewed, shaped for PowerShell and exports.</summary>
public sealed class CertificateRenewalInfo {
    /// <summary>The name the certificates are issued for.</summary>
    public string Name { get; set; } = string.Empty;
    /// <summary>The domain the series was found under, the same as <see cref="Domain"/>; null when issuances name no domain.</summary>
    public string? Subject { get; set; }
    /// <summary>The domain it was found under.</summary>
    public string? Domain { get; set; }
    /// <summary>How the series is renewed: Automated, Manual, Irregular or InsufficientHistory.</summary>
    public CertificateRenewalCadence Verdict { get; set; }
    /// <summary>The observed cadence, such as "every 365 days".</summary>
    public string Cadence { get; set; } = string.Empty;
    /// <summary>Issuer organisation of the newest certificate.</summary>
    public string Issuer { get; set; } = string.Empty;
    /// <summary>Why the series got its verdict.</summary>
    public string Reason { get; set; } = string.Empty;
    /// <summary>Newest issuance (UTC).</summary>
    public DateTime? LastIssued { get; set; }
    /// <summary>Expiry of the newest certificate (UTC).</summary>
    public DateTime? NextExpiry { get; set; }
    /// <summary>Validity of the newest certificate, in days.</summary>
    public int? ValidityDays { get; set; }
    /// <summary>Median days left on the previous certificate at each renewal; negative after expiry.</summary>
    public int? DaysBeforeExpiry { get; set; }
    /// <summary>Renewals that came after the previous certificate had expired.</summary>
    public int LapsedRenewals { get; set; }
    /// <summary>Renewals seen in certificate transparency.</summary>
    public int Renewals { get; set; }
    /// <summary>The next certificate lifetime step, such as "100 days from 2027-03-15".</summary>
    public CertificateLifetimeStep? NextStep { get; set; }
    /// <summary>Renewals a year the series needs at the next step.</summary>
    public int RenewalsPerYearAtNextStep { get; set; }

    /// <summary>Describes one series.</summary>
    public static CertificateRenewalInfo From(CertificateRenewalSeries series) {
        if (series == null) throw new ArgumentNullException(nameof(series));
        return new CertificateRenewalInfo {
            Name = series.Name,
            Subject = series.Domain,
            Domain = series.Domain,
            Verdict = series.Cadence,
            Cadence = series.CadenceText,
            Issuer = series.Issuer,
            Reason = series.Reason,
            LastIssued = series.LastIssuedUtc?.UtcDateTime,
            NextExpiry = series.NextExpiryUtc?.UtcDateTime,
            ValidityDays = series.LastValidityDays.HasValue ? (int)Math.Round(series.LastValidityDays.Value) : null,
            DaysBeforeExpiry = series.MedianDaysBeforeExpiry.HasValue ? (int)Math.Round(series.MedianDaysBeforeExpiry.Value) : null,
            LapsedRenewals = series.LapsedRenewals,
            Renewals = series.RenewalCount,
            NextStep = series.NextStep,
            RenewalsPerYearAtNextStep = series.RenewalsPerYearAtNextStep
        };
    }
}
