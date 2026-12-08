namespace DomainDetective;

/// <summary>Whether a TLS server negotiates a hybrid post-quantum key exchange. Readiness information, not a failure.</summary>
public enum PostQuantumKeyExchangeStatus {
    /// <summary>The probe did not run.</summary>
    NotEvaluated,
    /// <summary>The server selected a post-quantum group such as X25519MLKEM768.</summary>
    Supported,
    /// <summary>The server answered with a classical group or an older TLS version.</summary>
    NotSupported,
    /// <summary>The server did not answer either ClientHello, so support is unknown.</summary>
    Unknown
}
