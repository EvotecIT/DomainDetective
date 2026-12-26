namespace DomainDetective;

internal static class TlsCodes {
    public const string LegacyEnabled = "TLS.LegacyEnabled";
    public const string LegacyOffered = "TLS.LegacyOffered";
    public const string SctMissing = "TLS.CT.SctMissing";
    public const string SctInvalid = "TLS.CT.SctInvalid";
    public const string CtPolicyNotCompliant = "TLS.CT.PolicyNotCompliant";
    public const string OcspMustStapleMissing = "TLS.OCSP.MustStapleMissing";
    public const string WeakCipherNegotiated = "TLS.Cipher.WeakNegotiated";
    public const string InsecureCipherAccepted = "TLS.Cipher.InsecureAccepted";
    public const string NoForwardSecrecyAccepted = "TLS.Cipher.NoForwardSecrecyAccepted";
    /// <summary>Suites with forward secrecy that are meant for older clients only.</summary>
    public const string OlderCipherAccepted = "TLS.Cipher.OlderAccepted";
    public const string CipherScanClean = "TLS.Cipher.ScanClean";
    public const string CipherScanIncomplete = "TLS.Cipher.ScanIncomplete";
    public const string WeakKeyExchange = "TLS.Kex.Weak";
    public const string OcspStaplingPresent = "TLS.OCSP.StaplingPresent";
    public const string OcspStaplingMissing = "TLS.OCSP.StaplingMissing";
    public const string StrongProtocol = "TLS.Protocol.Strong";
    public const string PfsCipher = "TLS.Cipher.ForwardSecrecy";
    public const string ChainCaKeyP256 = "TLS.Chain.CaKeyP256";
    public const string ChainWeakSignatureHash = "TLS.Chain.WeakSignatureHash";
    public const string PostQuantumSupported = "TLS.PostQuantum.Supported";
    public const string PostQuantumNotSupported = "TLS.PostQuantum.NotSupported";
    public const string PostQuantumHelloRejected = "TLS.PostQuantum.HelloRejected";
}
