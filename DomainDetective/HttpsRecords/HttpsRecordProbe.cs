using System;
using System.Collections.Generic;
using System.IO;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Threading;
using System.Threading.Tasks;

namespace DomainDetective;

/// <summary>Outcome of one TLS connection to an endpoint from an HTTPS record.</summary>
internal enum HttpsRecordProbeResult {
    /// <summary>The server did what the record promises.</summary>
    Confirmed,
    /// <summary>The server answered, but not with what the record promises.</summary>
    Denied,
    /// <summary>Nothing listens on the port.</summary>
    Refused,
    /// <summary>The check could not be made.</summary>
    Unknown
}

internal static class HttpsRecordProbe {
    /// <summary>Whether this runtime can ask a server for HTTP/2; .NET Framework cannot.</summary>
#if NET8_0_OR_GREATER
    internal static readonly bool CanTestHttp2 = true;
#else
    internal static readonly bool CanTestHttp2 = false;
#endif

    /// <summary>Whether the server presents a valid certificate for a name.</summary>
    internal static async Task<HttpsRecordProbeResult> CertificateAsync(IPAddress address, int port, string name, TimeSpan timeout, CancellationToken token) {
        try {
            using TlsProbe.Result result = await TlsProbe.ProbeAsync(address, name, port, timeout, token).ConfigureAwait(false);
            return result.HostnameMatch && result.ChainValid ? HttpsRecordProbeResult.Confirmed : HttpsRecordProbeResult.Denied;
        } catch (Exception ex) when (Failure(ex, token) is { } failure) {
            return failure;
        }
    }

    /// <summary>Whether the server negotiates HTTP/2. .NET Framework cannot offer protocols, so there the answer is not known.</summary>
    internal static async Task<HttpsRecordProbeResult> Http2Async(IPAddress address, int port, string name, TimeSpan timeout, CancellationToken token) {
#if NET8_0_OR_GREATER
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(token);
        deadline.CancelAfter(timeout);
        try {
            using var client = new TcpClient(address.AddressFamily);
            await client.ConnectAsync(address, port, deadline.Token).ConfigureAwait(false);
            // The certificate is judged by the certificate checks; here only the protocol matters.
            using var tls = new SslStream(client.GetStream(), false, static (_, _, _, _) => true);
            await tls.AuthenticateAsClientAsync(new SslClientAuthenticationOptions {
                TargetHost = name,
                ApplicationProtocols = new List<SslApplicationProtocol> { SslApplicationProtocol.Http2, SslApplicationProtocol.Http11 }
            }, deadline.Token).ConfigureAwait(false);
            return tls.NegotiatedApplicationProtocol == SslApplicationProtocol.Http2 ? HttpsRecordProbeResult.Confirmed : HttpsRecordProbeResult.Denied;
        } catch (Exception ex) when (Failure(ex, token) is { } failure) {
            // A failed handshake says nothing about the protocol.
            return failure == HttpsRecordProbeResult.Denied ? HttpsRecordProbeResult.Unknown : failure;
        }
#else
        await Task.CompletedTask.ConfigureAwait(false);
        return HttpsRecordProbeResult.Unknown;
#endif
    }

    private static HttpsRecordProbeResult? Failure(Exception exception, CancellationToken token) {
        if (token.IsCancellationRequested) {
            return null;
        }
        return exception switch {
            SocketException { SocketErrorCode: SocketError.ConnectionRefused } => HttpsRecordProbeResult.Refused,
            // The server ended the handshake for this name.
            AuthenticationException => HttpsRecordProbeResult.Denied,
            SocketException or IOException or TimeoutException or OperationCanceledException or ObjectDisposedException => HttpsRecordProbeResult.Unknown,
            _ => null
        };
    }
}
