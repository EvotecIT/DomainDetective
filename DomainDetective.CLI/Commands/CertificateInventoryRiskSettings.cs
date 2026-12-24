using DomainDetective.Helpers;
using System;
using System.Diagnostics.CodeAnalysis;
using System.IO;
using System.Linq;
using System.Text;
using System.Text.Json;
using System.Threading.Tasks;


namespace DomainDetective.CLI.Commands;


/// <summary>
/// Settings for <see cref="CertificateInventoryRiskCommand"/>.
/// </summary>
internal sealed class CertificateInventoryRiskSettings {
    /// <summary>Certificate monitor cache directory (defaults to system temp path).</summary>
    public string? CacheDirectory { get; set; }

    /// <summary>Only include snapshots captured since this UTC timestamp.</summary>
    public DateTime? SinceUtc { get; set; }

    /// <summary>Warning threshold window in days for expiring certificates.</summary>
    public int ExpiringWithinDays { get; set; } = 30;

    /// <summary>Critical threshold window in days for expiring certificates.</summary>
    public int CriticalExpiringWithinDays { get; set; } = 7;

    /// <summary>Include endpoints with no detected risk findings.</summary>
    public bool IncludeHealthy { get; set; }

    /// <summary>Maximum endpoint rows returned.</summary>
    public int MaxEndpoints { get; set; } = 300;

    /// <summary>Optional minimum severity filter (None means no additional score filter).</summary>
    public string? MinimumSeverity { get; set; }

    /// <summary>Optional minimum endpoint risk score filter (0-100).</summary>
    public int? ScoreMin { get; set; }

    /// <summary>Optional maximum endpoint risk score filter (0-100).</summary>
    public int? ScoreMax { get; set; }

    /// <summary>Optional minimum reason-count filter (0 or greater).</summary>
    public int? ReasonCountMin { get; set; }

    /// <summary>Optional maximum reason-count filter (0 or greater).</summary>
    public int? ReasonCountMax { get; set; }

    /// <summary>Optional minimum certificate-reuse endpoint-count filter (1 or greater).</summary>
    public int? ReuseEndpointCountMin { get; set; }

    /// <summary>Optional maximum certificate-reuse endpoint-count filter (1 or greater).</summary>
    public int? ReuseEndpointCountMax { get; set; }

    /// <summary>Only include endpoints where the same certificate is reused across more than one distinct service.</summary>
    public bool ReuseCrossServiceOnly { get; set; }

    /// <summary>Only include endpoints where the same certificate is reused within a single distinct service.</summary>
    public bool ReuseSingleServiceOnly { get; set; }

    /// <summary>Optional minimum certificate-reuse distinct-service-count filter (1 or greater).</summary>
    public int? ReuseServiceCountMin { get; set; }

    /// <summary>Optional maximum certificate-reuse distinct-service-count filter (1 or greater).</summary>
    public int? ReuseServiceCountMax { get; set; }

    /// <summary>Optional minimum certificate-reuse distinct-port-count filter (1 or greater).</summary>
    public int? ReusePortCountMin { get; set; }

    /// <summary>Optional maximum certificate-reuse distinct-port-count filter (1 or greater).</summary>
    public int? ReusePortCountMax { get; set; }

    /// <summary>Only include endpoints where the same certificate is reused across more than one distinct port.</summary>
    public bool ReuseCrossPortOnly { get; set; }

    /// <summary>Only include endpoints where the same certificate is reused within a single distinct port.</summary>
    public bool ReuseSinglePortOnly { get; set; }

    /// <summary>Optional risk profile preset (Renewal14d, Renewal30d, FutureNotYetValid, Expired, HighRiskActive).</summary>
    public string? RiskProfile { get; set; }

    /// <summary>Optional case-insensitive reason substring filter (for example CertificateExpired, WeakKey, CtNotObserved).</summary>
    public string? ReasonContains { get; set; }

    /// <summary>Optional exact reason filters where any value can match (repeat option).</summary>
    public string[]? ReasonAnyOf { get; set; }

    /// <summary>Optional exact reason filters where all values must match (repeat option).</summary>
    public string[]? ReasonAllOf { get; set; }

    /// <summary>Optional case-insensitive issuer/root-issuer substring filter (for example DigiCert, Let's Encrypt, ISRG).</summary>
    public string? IssuerContains { get; set; }

    /// <summary>Optional case-insensitive issuer/root-issuer substring filters where any value can match (repeat option).</summary>
    public string[]? IssuerContainsAnyOf { get; set; }

    /// <summary>Optional case-insensitive issuer/root-issuer substring filters where all values must match (repeat option).</summary>
    public string[]? IssuerContainsAllOf { get; set; }

    /// <summary>Optional case-insensitive root-issuer substring filter.</summary>
    public string? RootIssuerContains { get; set; }

    /// <summary>Optional case-insensitive root-issuer substring filters where any value can match (repeat option).</summary>
    public string[]? RootIssuerContainsAnyOf { get; set; }

    /// <summary>Optional case-insensitive root-issuer substring filters where all values must match (repeat option).</summary>
    public string[]? RootIssuerContainsAllOf { get; set; }

    /// <summary>Optional leaf authority family exact-match filter (for example DigiCert, LetsEncrypt).</summary>
    public string? AuthorityFamilyEquals { get; set; }

    /// <summary>Optional root authority family exact-match filter (for example DigiCert, LetsEncrypt).</summary>
    public string? RootAuthorityFamilyEquals { get; set; }

    /// <summary>Optional CT/discovery source substring filter (for example crt.sh, shodan, censys).</summary>
    public string? CtSourceContains { get; set; }

    /// <summary>Optional CT template/configuration error substring filter.</summary>
    public string? CtTemplateErrorContains { get; set; }

    /// <summary>Optional chain-source substring filter (for example tls-handshake, aia-download).</summary>
    public string? ChainSourceContains { get; set; }

    /// <summary>Optional leaf-certificate thumbprint exact-match filter (hex string expected).</summary>
    public string? ThumbprintEquals { get; set; }

    /// <summary>Optional root-certificate thumbprint exact-match filter (hex string expected).</summary>
    public string? RootThumbprintEquals { get; set; }

    /// <summary>Optional leaf-certificate serial-number exact-match filter (hex string expected).</summary>
    public string? SerialNumberEquals { get; set; }

    /// <summary>Optional case-insensitive host substring filter.</summary>
    public string? HostContains { get; set; }

    /// <summary>Optional case-insensitive service exact-match filter (for example HTTPS, HTTPS-Alt, Custom TLS).</summary>
    public string? ServiceEquals { get; set; }

    /// <summary>Optional endpoint port exact-match filter (1-65535).</summary>
    public int? PortEquals { get; set; }

    /// <summary>Only include endpoints whose observed chain length is greater than or equal to this value.</summary>
    public int? ChainLengthMin { get; set; }

    /// <summary>Only include endpoints whose observed chain length is less than or equal to this value.</summary>
    public int? ChainLengthMax { get; set; }

    /// <summary>Only include endpoints whose observed intermediate count is greater than or equal to this value.</summary>
    public int? IntermediateCountMin { get; set; }

    /// <summary>Only include endpoints whose observed intermediate count is less than or equal to this value.</summary>
    public int? IntermediateCountMax { get; set; }

    /// <summary>Only include endpoints whose certificates were observed in CT logs.</summary>
    public bool CtObservedOnly { get; set; }

    /// <summary>Only include endpoints whose certificates were not observed in CT logs.</summary>
    public bool CtMissingOnly { get; set; }

    /// <summary>Only include endpoints with complete certificate chains.</summary>
    public bool ChainCompleteOnly { get; set; }

    /// <summary>Only include endpoints with incomplete certificate chains.</summary>
    public bool ChainIncompleteOnly { get; set; }

    /// <summary>Only include endpoints reachable on the scanned endpoint.</summary>
    public bool ReachableOnly { get; set; }

    /// <summary>Only include endpoints that were not reachable on the scanned endpoint.</summary>
    public bool UnreachableOnly { get; set; }

    /// <summary>Only include endpoints whose certificate matches the requested hostname.</summary>
    public bool HostnameMatchOnly { get; set; }

    /// <summary>Only include endpoints whose certificate does not match the requested hostname.</summary>
    public bool HostnameMismatchOnly { get; set; }

    /// <summary>Only include endpoints using self-signed certificates.</summary>
    public bool SelfSignedOnly { get; set; }

    /// <summary>Only include endpoints using CA-signed certificates.</summary>
    public bool CaSignedOnly { get; set; }

    /// <summary>Only include endpoints with weak keys.</summary>
    public bool WeakKeyOnly { get; set; }

    /// <summary>Only include endpoints without weak keys.</summary>
    public bool StrongKeyOnly { get; set; }

    /// <summary>Only include endpoints using SHA-1 signatures.</summary>
    public bool Sha1SignatureOnly { get; set; }

    /// <summary>Only include endpoints not using SHA-1 signatures.</summary>
    public bool NonSha1SignatureOnly { get; set; }

    /// <summary>Only include endpoints with expired certificates.</summary>
    public bool ExpiredOnly { get; set; }

    /// <summary>Only include endpoints with non-expired certificates.</summary>
    public bool NotExpiredOnly { get; set; }

    /// <summary>Only include endpoints with certificates that are not yet valid.</summary>
    public bool NotYetValidOnly { get; set; }

    /// <summary>Only include endpoints with certificates that are already valid (not in future).</summary>
    public bool AlreadyValidOnly { get; set; }

    /// <summary>Only include endpoints currently within certificate validity window.</summary>
    public bool CurrentlyValidOnly { get; set; }

    /// <summary>Only include endpoints currently outside certificate validity window.</summary>
    public bool CurrentlyInvalidOnly { get; set; }

    /// <summary>Only include endpoints whose days-to-expire is greater than or equal to this value.</summary>
    public int? DaysToExpireMin { get; set; }

    /// <summary>Only include endpoints whose days-to-expire is less than or equal to this value.</summary>
    public int? DaysToExpireMax { get; set; }

    /// <summary>Only include endpoints whose days-until-valid is greater than or equal to this value.</summary>
    public int? DaysUntilValidMin { get; set; }

    /// <summary>Only include endpoints whose days-until-valid is less than or equal to this value.</summary>
    public int? DaysUntilValidMax { get; set; }

    /// <summary>Optional authentication profile exact-match filter (for example ServerAuthOnly, ClientAuthOnly, MixedOrCustom).</summary>
    public string? AuthenticationProfileEquals { get; set; }

    /// <summary>Only include endpoints with recognized public CAs as the leaf issuer.</summary>
    public bool KnownCaOnly { get; set; }

    /// <summary>Only include endpoints with unrecognized/private CAs as the leaf issuer.</summary>
    public bool UnknownCaOnly { get; set; }

    /// <summary>Only include endpoints chaining to recognized public root CAs.</summary>
    public bool KnownRootCaOnly { get; set; }

    /// <summary>Only include endpoints chaining to unrecognized/private root CAs.</summary>
    public bool UnknownRootCaOnly { get; set; }

    /// <summary>Only include endpoints whose certificate allows server authentication EKU.</summary>
    public bool ServerAuthOnly { get; set; }

    /// <summary>Only include endpoints whose certificate allows client authentication EKU.</summary>
    public bool ClientAuthOnly { get; set; }

    /// <summary>Only include endpoints whose certificate allows secure-email EKU.</summary>
    public bool SecureEmailOnly { get; set; }

    /// <summary>Output JSON instead of tables.</summary>
    public bool Json { get; set; }

    /// <summary>Optional NDJSON output path for endpoint risk rows (one JSON object per line).</summary>
    public string? NdjsonPath { get; set; }

    /// <summary>Optional CSV output path for endpoint risk rows.</summary>
    public string? CsvPath { get; set; }
}
