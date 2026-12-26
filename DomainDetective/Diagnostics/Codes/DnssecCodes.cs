namespace DomainDetective;

internal static class DnssecCodes {
    public const string RrsigExpiring = "DNSSEC.RRSIG.Expiring";
    public const string RootAnchorExpired = "DNSSEC.RootAnchor.Expired";
    public const string RootAnchorExpiring = "DNSSEC.RootAnchor.Expiring";
    public const string DsDigestLengthUnexpected = "DNSSEC.DS.DigestLengthUnexpected";
    public const string DsAlgorithmUnknown = "DNSSEC.DS.AlgorithmUnknown";
    public const string DsAlgorithmDeprecated = "DNSSEC.DS.AlgorithmDeprecated";
    public const string DnskeyNotAuthenticated = "DNSSEC.DNSKEY.NotAuthenticated";
    public const string DsMissing = "DNSSEC.DS.Missing";
    public const string DsNotAuthenticated = "DNSSEC.DS.NotAuthenticated";
    public const string DsMismatch = "DNSSEC.DS.Mismatch";
    public const string Nsec3OptOutRisk = "DNSSEC.NSEC3.OptOutRisk";
    public const string Nsec3Iterations = "DNSSEC.NSEC3.Iterations";
    public const string CdsDelete = "DNSSEC.CDS.Delete";
    public const string CdsUnusable = "DNSSEC.CDS.Unusable";
    public const string CdsInconsistent = "DNSSEC.CDS.Inconsistent";
    public const string CdsPending = "DNSSEC.CDS.Pending";
    public const string NameServerUnsigned = "DNSSEC.NameServer.Unsigned";
    public const string NameServerDsMismatch = "DNSSEC.NameServer.DsMismatch";
    public const string NameServerSignatureExpired = "DNSSEC.NameServer.SignatureExpired";
    public const string NameServerKeysDiffer = "DNSSEC.NameServer.KeysDiffer";
    public const string NameServerCdsDiffer = "DNSSEC.NameServer.CdsDiffer";
    public const string NameServerNotChecked = "DNSSEC.NameServer.NotChecked";
    public const string SignaturesValid = "DNSSEC.Signatures.Valid";
    public const string ChainValid = "DNSSEC.Chain.Valid";
    public const string AuthenticDataMultiResolver = "DNSSEC.AD.MultiResolver";
    public const string DsPresent = "DNSSEC.DS.Present";
}
