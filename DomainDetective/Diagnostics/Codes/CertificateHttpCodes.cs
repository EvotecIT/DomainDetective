namespace DomainDetective;

internal static class CertificateHttpCodes {
    public const string FetchFailed = "CERTHTTP.Fetch.Failed";
    public const string ConnectFailed = "CERTHTTP.Connect.Failed";
    public const string Expired = "CERTHTTP.Certificate.Expired";
    public const string HostnameMismatch = "CERTHTTP.Hostname.Mismatch";
    public const string Revoked = "CERTHTTP.Certificate.Revoked";
    public const string Untrusted = "CERTHTTP.Chain.Untrusted";
    public const string MissingIntermediate = "CERTHTTP.Chain.MissingIntermediate";
    public const string ChainValid = "CERTHTTP.Chain.Valid";
    public const string ContentTypeValid = "CERTHTTP.ContentType.Valid";
}

