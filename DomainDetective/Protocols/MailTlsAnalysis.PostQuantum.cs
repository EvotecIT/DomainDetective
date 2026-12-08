using System;
using System.IO;
using System.Security.Authentication;
using System.Threading;
using System.Threading.Tasks;

namespace DomainDetective;

public partial class MailTlsAnalysis {
    /// <summary>
    /// Offers X25519MLKEM768 on a fresh connection (after STARTTLS where the port needs it). TLS versions come from the
    /// SslStream protocol probe, so a mail server sees one extra connection, or two when it fails the hybrid hello.
    /// </summary>
    private async Task ProbePostQuantumKeyExchange(MailProtocol protocol, MailTransportEndpoint endpoint, TlsResult result, InternalLogger? logger, CancellationToken token) {
        if (result.Protocol == SslProtocols.None) { return; }
        TimeSpan timeout = ConnectTimeout < TimeSpan.FromSeconds(10) ? TimeSpan.FromSeconds(10) : ConnectTimeout;
        PostQuantumKeyExchange pq = await TlsHelloProbe.ProbeAsync(async ct => {
            var client = await ConnectAsync(endpoint, ct).ConfigureAwait(false);
            try {
                var stream = client.GetStream();
                if (!UsesDirectTls(protocol, endpoint.Port)) {
                    var preparation = await NegotiateStartTlsAsync(protocol, stream, null, ct).ConfigureAwait(false);
                    if (!preparation.Ready) { throw new IOException("The server did not accept STARTTLS."); }
                }
                return (client, stream);
            } catch {
                client.Dispose();
                throw;
            }
        }, endpoint.HostName, timeout, probeVersions: false, token).ConfigureAwait(false);
        result.PostQuantumKeyExchange = pq.WithVersions(OfferedVersions(result, pq), result.ProtocolSupportComplete)
            .WithCertificateKey(result.Certificate == null ? null : CertificateKeyDescription.FromCertificate(result.Certificate));
        CertificateAnalysis.LogPostQuantumKeyExchange(logger, result.PostQuantumKeyExchange, endpoint.HostName + ":" + endpoint.Port);
    }

    /// <summary>
    /// TLS versions the protocol probe confirmed, plus the one the raw hello negotiated: it can reach a version the local
    /// SslStream cannot offer, such as TLS 1.3 on .NET Framework.
    /// </summary>
    internal static System.Collections.Generic.List<string> OfferedVersions(TlsResult result, PostQuantumKeyExchange pq) {
        string? negotiated = pq.Status is PostQuantumKeyExchangeStatus.Supported or PostQuantumKeyExchangeStatus.NotSupported ? pq.NegotiatedVersion : null;
        var offered = new System.Collections.Generic.List<string>();
        if (result.SupportsTls13 || result.Tls13Used || negotiated == "TLS 1.3") { offered.Add("TLS 1.3"); }
        if (result.SupportsTls12 || negotiated == "TLS 1.2") { offered.Add("TLS 1.2"); }
        if (result.SupportsTls11 || negotiated == "TLS 1.1") { offered.Add("TLS 1.1"); }
        if (result.SupportsTls10 || negotiated == "TLS 1.0") { offered.Add("TLS 1.0"); }
        return offered;
    }
}
