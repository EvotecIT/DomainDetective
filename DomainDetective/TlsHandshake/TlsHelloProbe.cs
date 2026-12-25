using System;
using System.Collections.Generic;
using System.IO;
using System.Net.Sockets;
using System.Threading;
using System.Threading.Tasks;
using DomainDetective.Helpers;

namespace DomainDetective;

/// <summary>
/// Sends a single ClientHello and reads the server's first flight, without completing the handshake. .NET's SslStream
/// does not expose the key exchange group, and the local platform may refuse to send old protocol versions, so these
/// probes write the hello themselves.
/// </summary>
internal static class TlsHelloProbe {
    private const int MaxFlightBytes = 256 * 1024;

    /// <summary>Opens a fresh connection that is ready for a ClientHello (after STARTTLS where the protocol needs it).</summary>
    internal delegate Task<(IDisposable Owner, Stream Stream)> Connector(CancellationToken token);

    /// <summary>
    /// Offers X25519MLKEM768 with classical groups and reports the group the server selects. When that hello fails,
    /// a classical-only hello tells a server that cannot negotiate at all from one that rejects the hybrid offer.
    /// With <paramref name="probeVersions"/>, also asks for TLS 1.2, 1.1 and 1.0 one at a time.
    /// </summary>
    internal static async Task<PostQuantumKeyExchange> ProbeAsync(Connector connect, string serverName, TimeSpan timeout,
        bool probeVersions, CancellationToken token) {
        Task<(TlsServerFlight Hybrid, TlsServerFlight? Classical)> keyExchange = KeyExchangeAsync(connect, serverName, timeout, token);
        Task<TlsServerFlight>[] versionProbes = probeVersions
            ? Array.ConvertAll(new[] { TlsClientHello.Tls12, TlsClientHello.Tls11, TlsClientHello.Tls10 },
                version => ExchangeAsync(connect, TlsClientHello.SingleVersion(serverName, version), timeout, token))
            : Array.Empty<Task<TlsServerFlight>>();
        // Await every probe together so a cancellation never leaves one unobserved.
        var all = new List<Task>(versionProbes) { keyExchange };
        await Task.WhenAll(all).ConfigureAwait(false);
        var (hybrid, classical) = await keyExchange.ConfigureAwait(false);
        var result = PostQuantumKeyExchange.FromFlights(hybrid, classical);
        if (!probeVersions) { return result; }
        TlsServerFlight? answered = Answered(hybrid) ? hybrid : classical;
        bool? tls13 = answered != null && Answered(answered)
            ? answered.Kind == TlsServerFlightKind.HelloRetryRequest || answered.Version == TlsClientHello.Tls13
            : null;
        TlsServerFlight tls12 = versionProbes[0].Result;
        return result.WithVersions(tls13, VersionVerdict(tls12, TlsClientHello.Tls12),
            VersionVerdict(versionProbes[1].Result, TlsClientHello.Tls11), VersionVerdict(versionProbes[2].Result, TlsClientHello.Tls10))
            .WithSentCertificates(tls12.Certificates);
    }

    private static async Task<(TlsServerFlight Hybrid, TlsServerFlight? Classical)> KeyExchangeAsync(Connector connect, string serverName,
        TimeSpan timeout, CancellationToken token) {
        TlsServerFlight hybrid = await ExchangeAsync(connect, TlsClientHello.KeyExchange(serverName, offerHybrid: true), timeout, token).ConfigureAwait(false);
        if (Answered(hybrid)) { return (hybrid, null); }
        TlsServerFlight classical = await ExchangeAsync(connect, TlsClientHello.KeyExchange(serverName, offerHybrid: false), timeout, token).ConfigureAwait(false);
        return (hybrid, classical);
    }

    /// <summary>
    /// Offers a single protocol version. True when the server accepts it; false when it answers with an older version or a
    /// protocol_version, handshake_failure or insufficient_security alert; null when the connection closed or failed
    /// without saying, which is not proof that the version is absent.
    /// </summary>
    internal static async Task<bool?> ProbeVersionAsync(Connector connect, string serverName, ushort version, TimeSpan timeout, CancellationToken token) {
        TlsServerFlight flight = await ExchangeAsync(connect, TlsClientHello.SingleVersion(serverName, version), timeout, token).ConfigureAwait(false);
        return VersionVerdict(flight, version);
    }

    internal static bool? VersionVerdict(TlsServerFlight flight, ushort version) => flight.Kind switch {
        TlsServerFlightKind.ServerHello when flight.Version == version => true,
        TlsServerFlightKind.ServerHello when flight.Version < version => false,
        TlsServerFlightKind.HelloRetryRequest when version == TlsClientHello.Tls13 => true,
        // Only protocol_version names the version. handshake_failure and insufficient_security can mean the server
        // refused our cipher suites or signature algorithms, which says nothing about the version.
        TlsServerFlightKind.Alert when flight.AlertDescription == 70 => false,
        _ => null
    };

    internal static bool Answered(TlsServerFlight flight) => flight.Kind is TlsServerFlightKind.ServerHello or TlsServerFlightKind.HelloRetryRequest;

    /// <summary>Connects, writes <paramref name="hello"/> and reads until the first flight parses, the server closes or the time runs out.</summary>
    internal static async Task<TlsServerFlight> ExchangeAsync(Connector connect, byte[] hello, TimeSpan timeout, CancellationToken token) {
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(token);
        deadline.CancelAfter(timeout);
        (IDisposable Owner, Stream Stream) connection;
        try {
            connection = await connect(deadline.Token).ConfigureAwait(false);
        } catch (Exception ex) when (!ExceptionHelper.IsFatal(ex)) {
            token.ThrowIfCancellationRequested();
            return TlsServerFlight.Unanswered(TlsServerFlightKind.None,
                deadline.IsCancellationRequested ? "the connection timed out" : "the connection failed: " + ex.Message, helloSent: false);
        }
        using (connection.Owner) {
            // Framework stream reads ignore the token; closing the connection ends them.
            using var registration = deadline.Token.Register(() => connection.Owner.Dispose());
            var buffer = new byte[16 * 1024];
            int length = 0;
            try {
                await connection.Stream.WriteAsync(hello, 0, hello.Length, deadline.Token).ConfigureAwait(false);
                await connection.Stream.FlushAsync(deadline.Token).ConfigureAwait(false);
                while (true) {
                    if (length == buffer.Length) {
                        if (buffer.Length >= MaxFlightBytes) {
                            return TlsServerFlight.TryParse(buffer, length, final: true) ?? TlsServerFlight.Unanswered(TlsServerFlightKind.NotTls, "the answer was too long");
                        }
                        Array.Resize(ref buffer, Math.Min(buffer.Length * 2, MaxFlightBytes));
                    }
                    int read = await connection.Stream.ReadAsync(buffer, length, buffer.Length - length, deadline.Token).ConfigureAwait(false);
                    if (read == 0) {
                        return TlsServerFlight.TryParse(buffer, length, final: true)
                            ?? TlsServerFlight.Unanswered(TlsServerFlightKind.Closed, "the server closed the connection without answering");
                    }
                    length += read;
                    TlsServerFlight? flight = TlsServerFlight.TryParse(buffer, length);
                    if (flight != null) { return flight; }
                }
            } catch (Exception ex) when (!ExceptionHelper.IsFatal(ex) &&
                                         (ex is IOException or SocketException or ObjectDisposedException or OperationCanceledException)) {
                // Closing the connection on cancellation surfaces as an I/O or disposed error on .NET Framework.
                token.ThrowIfCancellationRequested();
                if (deadline.IsCancellationRequested) {
                    return TlsServerFlight.TryParse(buffer, length, final: true)
                        ?? TlsServerFlight.Unanswered(TlsServerFlightKind.None, "the server did not answer in time");
                }
                return TlsServerFlight.TryParse(buffer, length, final: true)
                    ?? TlsServerFlight.Unanswered(TlsServerFlightKind.Closed, "the server reset the connection without answering");
            }
        }
    }
}
