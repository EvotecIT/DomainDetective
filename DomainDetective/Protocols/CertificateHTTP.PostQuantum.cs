using System;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;

namespace DomainDetective;

public partial class CertificateAnalysis {
    /// <summary>
    /// Gets the post-quantum readiness of the HTTPS endpoint: whether it negotiates X25519MLKEM768, which TLS versions it
    /// accepts and whether the certificate key is classical. Collected with the extended metadata; information only.
    /// </summary>
    public PostQuantumKeyExchange PostQuantumKeyExchange { get; private set; } = PostQuantumKeyExchange.NotEvaluated;

    /// <summary>
    /// Gets the subject of an intermediate certificate that the server does not send, although this machine could find it.
    /// Null when nothing is missing, when the server does not accept TLS 1.2 or when extended metadata was not collected.
    /// </summary>
    public string? MissingIntermediate { get; private set; }

    private async Task ProbePostQuantumKeyExchange(Uri uri, int port, CancellationToken token) {
        TimeSpan timeout = Timeout == System.Threading.Timeout.InfiniteTimeSpan || ProtocolProbeTimeout < Timeout ? ProtocolProbeTimeout : Timeout;
        PostQuantumKeyExchange = await TlsHelloProbe.ProbeAsync(async ct => {
            var tcp = await ConnectWithProxy(uri, port, ct).ConfigureAwait(false);
            return (tcp, tcp.GetStream());
        }, uri.IdnHost, timeout, probeVersions: true, token).ConfigureAwait(false);
    }

    /// <summary>
    /// Adds the certificate key, and uses the raw hello answers for TLS versions the SslStream probe could not settle,
    /// such as TLS 1.0 and 1.1 on hosts whose own TLS stack refuses to offer them.
    /// </summary>
    private void CompletePostQuantumKeyExchange(Uri uri, int port, InternalLogger? logger) {
        var pq = PostQuantumKeyExchange;
        if (pq.Status == PostQuantumKeyExchangeStatus.NotEvaluated) { return; }
        bool legacyBefore = SupportsTls10 || SupportsTls11;
        // Merge first, so the completeness flags and the readiness result read the same evidence.
        pq = WithConfirmedVersions(pq, SupportsTls13, SupportsTls12, SupportsTls11, SupportsTls10);
        SupportsTls13 |= pq.SupportsTls13 == true;
        SupportsTls12 |= pq.SupportsTls12 == true;
        SupportsTls11 |= pq.SupportsTls11 == true;
        SupportsTls10 |= pq.SupportsTls10 == true;
        LegacyProtocolSupportComplete |= pq.SupportsTls11.HasValue && pq.SupportsTls10.HasValue;
        ProtocolSupportComplete |= pq.TlsVersionsComplete;
        string endpoint = EndpointHostNormalizer.FormatUriHost(uri) + ":" + port;
        if (!legacyBefore && (SupportsTls10 || SupportsTls11)) {
            logger?.WriteWarningCode(TlsCodes.LegacyOffered, "Server offers legacy TLS ({0}{1}) on {2}",
                SupportsTls10 ? "1.0" : string.Empty,
                SupportsTls11 ? (SupportsTls10 ? "/1.1" : "1.1") : string.Empty,
                endpoint);
        }
        if (pq.SentCertificates != null) {
            MissingIntermediate = SentCertificateChain.FindMissingIntermediate(pq.SentCertificates, Chain, CertificateChainKeyInspector.HasTrustedRootNamed);
        }
        PostQuantumKeyExchange = pq.WithSentCertificates(null).WithCertificateKey(ChainKeys.FirstOrDefault()?.Key);
        LogPostQuantumKeyExchange(logger, PostQuantumKeyExchange, endpoint);
    }

    /// <summary>
    /// Adds the versions the SslStream probe negotiated. Either probe confirming a version is enough; a version neither probe
    /// settled stays unknown, because a failed SslStream handshake does not prove the version is off.
    /// </summary>
    internal static PostQuantumKeyExchange WithConfirmedVersions(PostQuantumKeyExchange pq, bool tls13, bool tls12, bool tls11, bool tls10) =>
        pq.WithVersions(tls13 ? true : pq.SupportsTls13, tls12 ? true : pq.SupportsTls12, tls11 ? true : pq.SupportsTls11, tls10 ? true : pq.SupportsTls10);

    internal static void LogPostQuantumKeyExchange(InternalLogger? logger, PostQuantumKeyExchange pq, string endpoint) {
        switch (pq.Status) {
            case PostQuantumKeyExchangeStatus.Supported:
                logger?.WriteInformationCode(TlsCodes.PostQuantumSupported, "Post-quantum key exchange supported on {0}: {1}", endpoint, pq.Detail ?? pq.Summary);
                break;
            case PostQuantumKeyExchangeStatus.NotSupported when pq.HybridHelloRejected:
                logger?.WriteWarningCode(TlsCodes.PostQuantumHelloRejected, "Post-quantum key exchange not supported on {0}: {1}", endpoint, pq.Detail ?? pq.Summary);
                break;
            case PostQuantumKeyExchangeStatus.NotSupported:
                logger?.WriteInformationCode(TlsCodes.PostQuantumNotSupported, "Post-quantum key exchange not supported on {0}: {1}", endpoint, pq.Detail ?? pq.Summary);
                break;
            case PostQuantumKeyExchangeStatus.Unknown:
                logger?.WriteVerbose("Post-quantum key exchange unknown on {0}: {1}", endpoint, pq.Detail ?? pq.Summary);
                break;
        }
    }
}
