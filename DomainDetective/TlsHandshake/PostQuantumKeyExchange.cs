using System;
using System.Collections.Generic;

namespace DomainDetective;

/// <summary>
/// Post-quantum readiness of a TLS endpoint: whether it negotiates the hybrid X25519MLKEM768 key exchange that current
/// browsers offer, which TLS versions it still accepts, and whether its certificate key is classical. Information only:
/// classical key exchange is not a failure today, and every publicly trusted certificate key is still classical.
/// </summary>
public sealed class PostQuantumKeyExchange {
    /// <summary>The result before any probe ran.</summary>
    public static PostQuantumKeyExchange NotEvaluated { get; } = new();

    /// <summary>Gets a short answer such as <c>supported (X25519MLKEM768)</c> or <c>not supported (server chose X25519)</c>.</summary>
    public string Summary => Status switch {
        PostQuantumKeyExchangeStatus.Supported => $"supported ({SelectedGroup})",
        PostQuantumKeyExchangeStatus.NotSupported when HybridHelloRejected => "not supported (hybrid ClientHello rejected)",
        PostQuantumKeyExchangeStatus.NotSupported when NegotiatedVersion != null && NegotiatedVersion != "TLS 1.3" => $"not supported ({NegotiatedVersion} only)",
        PostQuantumKeyExchangeStatus.NotSupported when SelectedGroup != null => $"not supported (server chose {TlsNamedGroups.Label(SelectedGroup)})",
        PostQuantumKeyExchangeStatus.NotSupported => "not supported",
        PostQuantumKeyExchangeStatus.Unknown => "unknown",
        _ => "not checked"
    };

    /// <summary>Gets whether the server negotiated a post-quantum key exchange.</summary>
    public PostQuantumKeyExchangeStatus Status { get; private set; } = PostQuantumKeyExchangeStatus.NotEvaluated;

    /// <summary>Gets the key exchange group the server selected, such as <c>X25519MLKEM768</c> or <c>X25519</c>.</summary>
    public string? SelectedGroup { get; private set; }

    /// <summary>Gets whether the server answered with a HelloRetryRequest asking for a key share in <see cref="SelectedGroup"/>.</summary>
    public bool HelloRetryRequested { get; private set; }

    /// <summary>Gets the protocol version the server selected for a ClientHello offering TLS 1.3 and 1.2.</summary>
    public string? NegotiatedVersion { get; private set; }

    /// <summary>
    /// Gets whether the server (or a device in front of it) failed a ClientHello that offered X25519MLKEM768 but accepted a
    /// classical one. Clients that offer the hybrid group by default, as current browsers do, can fail to connect.
    /// </summary>
    public bool HybridHelloRejected { get; private set; }

    /// <summary>Gets the TLS versions the server accepted when each was offered on its own, newest first. Empty when not probed.</summary>
    public IReadOnlyList<string> TlsVersionsOffered { get; private set; } = Array.Empty<string>();

    /// <summary>Gets whether every TLS version probe gave a definite answer.</summary>
    public bool TlsVersionsComplete { get; private set; }

    /// <summary>
    /// Gets whether TLS 1.2 or older is still accepted. Those versions cannot carry a post-quantum key exchange.
    /// Null when the versions were not probed or an answer is missing.
    /// </summary>
    public bool? Tls12OrOlderOffered { get; private set; }

    /// <summary>Gets the server certificate key, such as <c>RSA 2048</c> or <c>EC P-256</c>.</summary>
    public string? CertificateKey { get; private set; }

    /// <summary>Gets whether the server certificate key is post-quantum (ML-DSA or SLH-DSA). Publicly trusted certificates are classical today.</summary>
    public bool CertificateKeyPostQuantum { get; private set; }

    /// <summary>Gets what the server answered, in a sentence.</summary>
    public string? Detail { get; private set; }

    internal bool? SupportsTls13 { get; private set; }
    internal bool? SupportsTls12 { get; private set; }
    internal bool? SupportsTls11 { get; private set; }
    internal bool? SupportsTls10 { get; private set; }
    /// <summary>Certificates the server sent in the TLS 1.2 probe, or null when it did not complete one.</summary>
    internal IReadOnlyList<byte[]>? SentCertificates { get; private set; }

    /// <inheritdoc />
    public override string ToString() => Summary;

    internal static PostQuantumKeyExchange FromFlights(TlsServerFlight hybrid, TlsServerFlight? classical) {
        if (TlsHelloProbe.Answered(hybrid)) {
            var result = Describe(hybrid);
            if (hybrid.Group is int group && TlsNamedGroups.IsPostQuantum(group)) {
                result.Status = PostQuantumKeyExchangeStatus.Supported;
                result.Detail = $"The server selected {result.SelectedGroup} with {result.NegotiatedVersion}.";
            } else {
                result.Status = PostQuantumKeyExchangeStatus.NotSupported;
                result.Detail = hybrid.Version < TlsClientHello.Tls13
                    ? $"The server negotiated {result.NegotiatedVersion}; a post-quantum key exchange needs TLS 1.3."
                    : hybrid.Kind == TlsServerFlightKind.HelloRetryRequest
                        ? $"The server asked for a {result.SelectedGroup} key share instead of X25519MLKEM768."
                        : $"The server chose {result.SelectedGroup} over X25519MLKEM768.";
            }
            return result;
        }
        string failure = Failure(hybrid);
        // A connection that failed before the hybrid ClientHello went out is no evidence against it.
        if (classical != null && TlsHelloProbe.Answered(classical) && hybrid.HelloSent) {
            var result = Describe(classical);
            result.Status = PostQuantumKeyExchangeStatus.NotSupported;
            result.HybridHelloRejected = true;
            result.Detail = $"A ClientHello offering X25519MLKEM768 failed ({failure}) but a classical one succeeded. Clients that offer the hybrid group by default, as current browsers do, may fail to connect.";
            return result;
        }
        return new PostQuantumKeyExchange {
            Status = PostQuantumKeyExchangeStatus.Unknown,
            Detail = $"The server did not complete a ClientHello ({failure})."
        };
    }

    private static PostQuantumKeyExchange Describe(TlsServerFlight flight) {
        string? group = flight.Group is int id ? TlsNamedGroups.Name(id)
            : flight.DhPrimeBits is int bits ? $"DHE {bits}-bit"
            : flight.RsaKeyTransport ? "RSA key transport" : null;
        return new PostQuantumKeyExchange {
            SelectedGroup = group,
            HelloRetryRequested = flight.Kind == TlsServerFlightKind.HelloRetryRequest,
            NegotiatedVersion = TlsServerFlight.VersionName(flight.Kind == TlsServerFlightKind.HelloRetryRequest ? TlsClientHello.Tls13 : flight.Version)
        };
    }

    private static string Failure(TlsServerFlight flight) => flight.Kind switch {
        TlsServerFlightKind.Alert => "the server sent " + TlsServerFlight.AlertName(flight.AlertDescription),
        TlsServerFlightKind.NotTls => "the answer was not TLS",
        _ => flight.Failure ?? "no answer"
    };

    internal PostQuantumKeyExchange WithVersions(bool? tls13, bool? tls12, bool? tls11, bool? tls10) {
        var copy = (PostQuantumKeyExchange)MemberwiseClone();
        copy.SupportsTls13 = tls13;
        copy.SupportsTls12 = tls12;
        copy.SupportsTls11 = tls11;
        copy.SupportsTls10 = tls10;
        var offered = new List<string>();
        if (tls13 == true) { offered.Add("TLS 1.3"); }
        if (tls12 == true) { offered.Add("TLS 1.2"); }
        if (tls11 == true) { offered.Add("TLS 1.1"); }
        if (tls10 == true) { offered.Add("TLS 1.0"); }
        copy.TlsVersionsOffered = offered;
        copy.TlsVersionsComplete = tls13.HasValue && tls12.HasValue && tls11.HasValue && tls10.HasValue;
        copy.Tls12OrOlderOffered = tls12 == true || tls11 == true || tls10 == true ? true
            : tls12 == false && tls11 == false && tls10 == false ? false : null;
        return copy;
    }

    /// <summary>Returns a copy that takes TLS version support from another probe, for endpoints where only the key exchange was probed here.</summary>
    internal PostQuantumKeyExchange WithVersions(IEnumerable<string> offered, bool complete) {
        var copy = (PostQuantumKeyExchange)MemberwiseClone();
        var list = new List<string>(offered);
        copy.TlsVersionsOffered = list;
        copy.TlsVersionsComplete = complete;
        copy.Tls12OrOlderOffered = list.Exists(version => version != "TLS 1.3") ? true : complete ? false : null;
        return copy;
    }

    internal PostQuantumKeyExchange WithSentCertificates(IReadOnlyList<byte[]>? certificates) {
        var copy = (PostQuantumKeyExchange)MemberwiseClone();
        copy.SentCertificates = certificates;
        return copy;
    }

    internal PostQuantumKeyExchange WithCertificateKey(CertificateKeyDescription? key) {
        if (key == null) { return this; }
        var copy = (PostQuantumKeyExchange)MemberwiseClone();
        copy.CertificateKey = key.DisplayName;
        copy.CertificateKeyPostQuantum = key.IsPostQuantum;
        return copy;
    }
}
