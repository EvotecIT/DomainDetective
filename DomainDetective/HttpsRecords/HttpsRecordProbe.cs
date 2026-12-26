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
            return failure;
        }
#else
        await Task.CompletedTask.ConfigureAwait(false);
        return HttpsRecordProbeResult.Unknown;
#endif
    }

    /// <summary>
    /// Whether the server answers QUIC version 1 over UDP. The packet names a version that does not exist, so every QUIC server
    /// replies with the versions it knows (RFC 9000 section 6). This needs no HTTP/3 support on this computer.
    /// </summary>
    internal static async Task<HttpsRecordProbeResult> QuicAsync(IPAddress address, int port, TimeSpan timeout, CancellationToken token) {
        var packet = new byte[1200]; // Servers ignore shorter first packets.
        var ids = new byte[16];
        using (var random = System.Security.Cryptography.RandomNumberGenerator.Create()) { random.GetBytes(ids); }
        packet[0] = 0xC0;
        for (int i = 1; i <= 4; i++) { packet[i] = 0x1A; }
        packet[5] = packet[14] = 8;
        Buffer.BlockCopy(ids, 0, packet, 6, 8);
        Buffer.BlockCopy(ids, 8, packet, 15, 8);

        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(token);
        deadline.CancelAfter(timeout);
        try {
            using var client = new UdpClient(address.AddressFamily);
            client.Connect(address, port);
            Task<UdpReceiveResult> reply = client.ReceiveAsync();
            // Closing the socket at the deadline ends the read; nobody waits for its error then.
            _ = reply.ContinueWith(static task => { _ = task.Exception; }, CancellationToken.None, TaskContinuationOptions.OnlyOnFaulted, TaskScheduler.Default);
            while (true) {
                await client.SendAsync(packet, packet.Length).ConfigureAwait(false);
                // UDP packets get lost, so ask again every second.
                if (await Task.WhenAny(reply, Task.Delay(1000, deadline.Token)).ConfigureAwait(false) != reply) {
                    deadline.Token.ThrowIfCancellationRequested();
                    continue;
                }
                if (KnowsQuicV1((await reply.ConfigureAwait(false)).Buffer, ids) is { } known) {
                    return known ? HttpsRecordProbeResult.Confirmed : HttpsRecordProbeResult.Denied;
                }
                return HttpsRecordProbeResult.Unknown;
            }
        } catch (SocketException ex) when (ex.SocketErrorCode == SocketError.ConnectionReset && !token.IsCancellationRequested) {
            // Windows reports a closed UDP port this way.
            return HttpsRecordProbeResult.Refused;
        } catch (Exception ex) when (Failure(ex, token) is { } failure) {
            return failure;
        }
    }

    /// <summary>Reads a version negotiation packet; null when it is not the answer to ours.</summary>
    internal static bool? KnowsQuicV1(byte[] reply, byte[] ids) {
        if (reply.Length < 27 || (reply[0] & 0x80) == 0 || (reply[1] | reply[2] | reply[3] | reply[4]) != 0 || reply[5] != 8 || reply[14] != 8) { return null; }
        // The server swaps the two identifiers.
        for (int i = 0; i < 8; i++) {
            if (reply[6 + i] != ids[8 + i] || reply[15 + i] != ids[i]) { return null; }
        }
        for (int i = 23; i + 4 <= reply.Length; i += 4) {
            if (reply[i] == 0 && reply[i + 1] == 0 && reply[i + 2] == 0 && reply[i + 3] == 1) { return true; }
        }
        return false;
    }

    private static HttpsRecordProbeResult? Failure(Exception exception, CancellationToken token) {
        if (token.IsCancellationRequested) {
            return null;
        }
        return exception switch {
            SocketException { SocketErrorCode: SocketError.ConnectionRefused } => HttpsRecordProbeResult.Refused,
            // A failed handshake says nothing about the certificate or the protocol.
            AuthenticationException or SocketException or IOException or TimeoutException or OperationCanceledException or ObjectDisposedException => HttpsRecordProbeResult.Unknown,
            _ => null
        };
    }
}
