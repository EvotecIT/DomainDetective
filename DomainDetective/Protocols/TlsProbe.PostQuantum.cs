using System;
using System.Net;
using System.Net.Sockets;
using System.Threading;
using System.Threading.Tasks;

namespace DomainDetective;

public static partial class TlsProbe {
    private static readonly TimeSpan DefaultPostQuantumTimeout = TimeSpan.FromSeconds(10);

    /// <summary>
    /// Offers X25519MLKEM768 with classical groups and reports the group the server selects. With
    /// <paramref name="probeVersions"/>, also asks for TLS 1.2, 1.1 and 1.0 one at a time (three more connections).
    /// Information only; failures are reported in the result rather than thrown.
    /// </summary>
    /// <param name="host">Host name to connect to, also sent as SNI.</param>
    /// <param name="port">TLS port.</param>
    /// <param name="timeout">Time allowed for each connection; 10 seconds when null.</param>
    /// <param name="probeVersions">Whether to probe TLS 1.2, 1.1 and 1.0 support.</param>
    /// <param name="token">Cancellation token.</param>
    public static Task<PostQuantumKeyExchange> ProbePostQuantumKeyExchangeAsync(string host, int port = 443, TimeSpan? timeout = null,
        bool probeVersions = true, CancellationToken token = default) {
        ValidateHost(host);
        return TlsHelloProbe.ProbeAsync(async ct => {
            var client = new TcpClient();
            try {
                await ConnectAsync(client, host, port, ct).ConfigureAwait(false);
                return (client, client.GetStream());
            } catch {
                client.Dispose();
                throw;
            }
        }, host, timeout ?? DefaultPostQuantumTimeout, probeVersions, token);
    }

    /// <summary>
    /// Offers X25519MLKEM768 to a specific address while sending <paramref name="sniHost"/> as SNI. See
    /// <see cref="ProbePostQuantumKeyExchangeAsync(string, int, TimeSpan?, bool, CancellationToken)"/>.
    /// </summary>
    /// <param name="address">Address to connect to.</param>
    /// <param name="sniHost">Host name sent as SNI.</param>
    /// <param name="port">TLS port.</param>
    /// <param name="timeout">Time allowed for each connection; 10 seconds when null.</param>
    /// <param name="probeVersions">Whether to probe TLS 1.2, 1.1 and 1.0 support.</param>
    /// <param name="token">Cancellation token.</param>
    public static Task<PostQuantumKeyExchange> ProbePostQuantumKeyExchangeAsync(IPAddress address, string sniHost, int port = 443,
        TimeSpan? timeout = null, bool probeVersions = true, CancellationToken token = default) {
        if (address == null) { throw new ArgumentNullException(nameof(address)); }
        ValidateSniHost(sniHost);
        return TlsHelloProbe.ProbeAsync(async ct => {
            var client = new TcpClient(address.AddressFamily);
            try {
                await ConnectAsync(client, address, port, ct).ConfigureAwait(false);
                return (client, client.GetStream());
            } catch {
                client.Dispose();
                throw;
            }
        }, sniHost, timeout ?? DefaultPostQuantumTimeout, probeVersions, token);
    }
}
