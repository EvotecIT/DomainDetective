namespace DomainDetective;

/// <summary>How a certificate series is renewed, inferred from its issuance history in certificate transparency.</summary>
public enum CertificateRenewalCadence {
    /// <summary>Too few issuances to see a pattern.</summary>
    InsufficientHistory,
    /// <summary>Reissued on a short, regular cycle well before expiry: the pattern of ACME or other automation.</summary>
    Automated,
    /// <summary>Reissued about once a year, or only when the previous certificate was close to expiry: the pattern of a hand renewal.</summary>
    Manual,
    /// <summary>Reissued at intervals too uneven to call either way.</summary>
    Irregular
}

/// <summary>
/// Thresholds that decide <see cref="CertificateRenewalCadence"/>. The defaults suit public TLS certificates; every
/// decision reads the issuance dates and validity only, never the issuer's name.
/// </summary>
public sealed class CertificateRenewalCadenceOptions {
    /// <summary>Renewals needed before a series is classified; fewer give <see cref="CertificateRenewalCadence.InsufficientHistory"/>. Default 3.</summary>
    public int MinimumRenewals { get; set; } = 3;

    /// <summary>Issuances of a series this close together count as one renewal (for example an RSA and an ECDSA certificate). Default 3 days.</summary>
    public double SameRenewalWindowDays { get; set; } = 3;

    /// <summary>A median interval at or under this many days reads as automated. Default 100.</summary>
    public double AutomatedMaximumIntervalDays { get; set; } = 100;

    /// <summary>
    /// Between <see cref="AutomatedMaximumIntervalDays"/> and <see cref="ManualMinimumIntervalDays"/>, a series still reads
    /// as automated when it is renewed with at least this share of the previous certificate's lifetime left (ACME
    /// clients renew at about two thirds). Default 0.25.
    /// </summary>
    public double AutomatedMinimumLeadFraction { get; set; } = 0.25;

    /// <summary>A median interval at or over this many days reads as manual. Default 150.</summary>
    public double ManualMinimumIntervalDays { get; set; } = 150;

    /// <summary>Renewed with less than this share of the previous certificate's lifetime left, or after it expired, reads as manual. Default 0.1.</summary>
    public double NearExpiryLeadFraction { get; set; } = 0.1;

    /// <summary>
    /// Intervals whose median absolute deviation exceeds this share of the median are irregular. Default 0.5, so one
    /// odd reissue among regular ones does not change the verdict.
    /// </summary>
    public double IrregularIntervalSpread { get; set; } = 0.5;

    /// <summary>A series whose newest certificate expired more than this many days ago is no longer in use and is left out. Default 30.</summary>
    public double RetiredAfterDays { get; set; } = 30;

    /// <summary>The defaults.</summary>
    public static CertificateRenewalCadenceOptions Default { get; } = new();
}
