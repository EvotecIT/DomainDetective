using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Threading;
using System.Threading.Tasks;

namespace DomainDetective.Tests;

public class TestTlsCipherSuiteAnalysis {
    private enum Refusal { Alert, Close, Silence, InternalError }

    [Fact]
    public async Task ListsEverySuiteOfEveryVersionBestFirst() {
        using var server = new FakeServer(Refusal.Alert, new() {
            [0x0304] = new ushort[] { 0x1302, 0x1301 },
            [0x0303] = new ushort[] { 0xC02F, 0xC013, 0x009C, 0x0005 },
            [0x0301] = new ushort[] { 0x000A }
        });

        TlsCipherSuiteAnalysis analysis = await RunAsync(server);

        Assert.True(analysis.Complete);
        Assert.Equal(new[] { "TLS 1.3", "TLS 1.2", "TLS 1.0" }, analysis.Protocols);
        Assert.Equal(new[] { 0x1302, 0x1301, 0xC02F, 0xC013, 0x009C, 0x0005, 0x000A }, analysis.CipherSuites.Select(suite => suite.Id));
        Assert.Equal(new[] {
            TlsCipherStrength.Recommended, TlsCipherStrength.Recommended, TlsCipherStrength.Recommended, TlsCipherStrength.Acceptable,
            TlsCipherStrength.Weak, TlsCipherStrength.Insecure, TlsCipherStrength.Insecure
        }, analysis.CipherSuites.Select(suite => suite.Strength));
        Assert.Contains(analysis.Assessments, finding => finding.Code == TlsCodes.InsecureCipherAccepted && finding.Message.Contains("TLS_RSA_WITH_RC4_128_SHA"));
        Assert.Contains(analysis.Assessments, finding => finding.Code == TlsCodes.NoForwardSecrecyAccepted);
        Assert.Contains(analysis.Assessments, finding => finding.Code == TlsCodes.LegacyOffered);
    }

    [Fact]
    public async Task ModernServerIsClean() {
        using var server = new FakeServer(Refusal.Alert, new() { [0x0304] = new ushort[] { 0x1301 }, [0x0303] = new ushort[] { 0xC02B } });

        TlsCipherSuiteAnalysis analysis = await RunAsync(server);

        Assert.Equal(TlsCodes.CipherScanClean, Assert.Single(analysis.Assessments).Code);
    }

    [Fact]
    public async Task ClosedConnectionsDoNotProveThatAVersionIsOff() {
        using var server = new FakeServer(Refusal.Close, new() { [0x0303] = new ushort[] { 0xC02B } });

        TlsCipherSuiteAnalysis analysis = await RunAsync(server);

        Assert.Equal(new[] { "TLS 1.2" }, analysis.Protocols);
        Assert.False(analysis.Complete);
        Assert.Contains(analysis.Assessments, finding => finding.Code == TlsCodes.CipherScanIncomplete);
        Assert.DoesNotContain(analysis.Assessments, finding => finding.Code == TlsCodes.CipherScanClean);
    }

    [Fact]
    public async Task AClosedConnectionLeavesTheListIncompleteAfterAnAcceptedSuite() {
        using var server = new FakeServer(Refusal.Close, new() {
            [0x0304] = new ushort[] { 0x1301 }, [0x0303] = new ushort[] { 0xC02B }, [0x0302] = new ushort[] { 0xC013 }, [0x0301] = new ushort[] { 0xC013 }, [0x0300] = new ushort[] { 0xC013 }
        });

        TlsCipherSuiteAnalysis analysis = await RunAsync(server);

        Assert.Equal(5, analysis.Protocols.Count);
        Assert.False(analysis.Complete);
    }

    [Fact]
    public async Task SuitesForOlderClientsAreNotCalledClean() {
        using var server = new FakeServer(Refusal.Alert, new() { [0x0303] = new ushort[] { 0xC02F, 0xC027, 0x009E } });

        TlsCipherSuiteAnalysis analysis = await RunAsync(server);

        Assert.True(analysis.Complete);
        Assert.Equal(new string?[] { null, "CBC mode", "finite-field Diffie-Hellman" }, analysis.CipherSuites.OrderBy(suite => suite.Reason).Select(suite => suite.Reason));
        Assert.Equal(TlsCodes.OlderCipherAccepted, Assert.Single(analysis.Assessments).Code);
    }

    [Fact]
    public async Task AServerErrorLeavesTheListIncomplete() {
        using var server = new FakeServer(Refusal.InternalError, new() { [0x0304] = new ushort[] { 0x1301 }, [0x0303] = new ushort[] { 0xC02B } });

        TlsCipherSuiteAnalysis analysis = await RunAsync(server);

        Assert.Equal(new[] { "TLS 1.3", "TLS 1.2" }, analysis.Protocols);
        Assert.False(analysis.Complete);
        Assert.DoesNotContain(analysis.Assessments, finding => finding.Code == TlsCodes.CipherScanClean);
    }

    [Fact(Timeout = 20000)]
    public async Task SilentServerEndsWithTheTotalTimeout() {
        using var server = new FakeServer(Refusal.Silence, new());

        TlsCipherSuiteAnalysis analysis = await RunAsync(server, TimeSpan.FromMilliseconds(500));

        Assert.Empty(analysis.CipherSuites);
        Assert.False(analysis.Complete);
    }

    [Fact(Timeout = 20000)]
    public async Task CancellationStopsTheScan() {
        using var server = new FakeServer(Refusal.Silence, new());
        using var cancel = new CancellationTokenSource(TimeSpan.FromMilliseconds(200));

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
            new TlsCipherSuiteAnalysis().Analyze("127.0.0.1", server.Port, new InternalLogger(), cancel.Token));
    }

    private static async Task<TlsCipherSuiteAnalysis> RunAsync(FakeServer server, TimeSpan? totalTimeout = null) {
        var analysis = new TlsCipherSuiteAnalysis { TotalTimeout = totalTimeout ?? TimeSpan.FromSeconds(60) };
        await analysis.Analyze("127.0.0.1", server.Port, new InternalLogger());
        return analysis;
    }

    /// <summary>Answers a ClientHello with the first suite of its own list that the client offers.</summary>
    private sealed class FakeServer : IDisposable {
        private readonly TcpListener _listener = new(IPAddress.Loopback, 0);
        private readonly CancellationTokenSource _stop = new();
        private readonly Refusal _refusal;
        private readonly Dictionary<int, ushort[]> _suites;

        internal FakeServer(Refusal refusal, Dictionary<int, ushort[]> suites) {
            _refusal = refusal;
            _suites = suites;
            _listener.Start();
            _ = AcceptAsync();
        }

        internal int Port => ((IPEndPoint)_listener.LocalEndpoint).Port;

        public void Dispose() {
            _stop.Cancel();
            _listener.Stop();
        }

        private async Task AcceptAsync() {
            try {
                while (true) {
                    _ = AnswerAsync(await _listener.AcceptTcpClientAsync());
                }
            } catch (Exception error) when (error is InvalidOperationException or SocketException) {
            }
        }

        private async Task AnswerAsync(TcpClient client) {
            using (client) {
                try {
                    NetworkStream stream = client.GetStream();
                    byte[] header = await ReadAsync(stream, 5);
                    byte[] hello = await ReadAsync(stream, header[3] << 8 | header[4]);
                    int position = 4 + 2 + 32;
                    position += 1 + hello[position];
                    int count = (hello[position] << 8 | hello[position + 1]) / 2;
                    var offered = Enumerable.Range(0, count).Select(i => (ushort)(hello[position + 2 + i * 2] << 8 | hello[position + 3 + i * 2])).ToList();
                    int version = offered.Any(suite => suite >> 8 == 0x13) ? 0x0304 : hello[4] << 8 | hello[5];
                    bool known = _suites.TryGetValue(version, out ushort[]? own);
                    ushort chosen = known ? own!.FirstOrDefault(offered.Contains) : (ushort)0;
                    if (chosen != 0) {
                        await WriteAsync(stream, Hello(version, chosen));
                    } else if (_refusal is Refusal.Alert or Refusal.InternalError) {
                        await WriteAsync(stream, new byte[] { 21, 3, 1, 0, 2, 2, (byte)(!known ? 70 : _refusal == Refusal.Alert ? 40 : 80) });
                    } else if (_refusal == Refusal.Silence) {
                        await Task.Delay(Timeout.Infinite, _stop.Token);
                    }
                } catch (Exception error) when (error is OperationCanceledException or IOException or ObjectDisposedException) {
                }
            }
        }

        private Task WriteAsync(NetworkStream stream, byte[] data) => stream.WriteAsync(data, 0, data.Length, _stop.Token);

        private async Task<byte[]> ReadAsync(NetworkStream stream, int count) {
            var data = new byte[count];
            for (int length = 0; length < count;) {
                int read = await stream.ReadAsync(data, length, count - length, _stop.Token);
                if (read == 0) { throw new EndOfStreamException(); }
                length += read;
            }
            return data;
        }

        private static byte[] Hello(int version, ushort suite) {
            var body = new List<byte> { (byte)3, (byte)(version == 0x0304 ? 3 : version & 0xFF) };
            body.AddRange(new byte[32]);
            body.AddRange(new byte[] { 0, (byte)(suite >> 8), (byte)suite, 0 });
            if (version == 0x0304) { body.AddRange(new byte[] { 0, 6, 0, 0x2B, 0, 2, 3, 4 }); }
            var message = new List<byte> { 2, 0, 0, (byte)body.Count };
            message.AddRange(body);
            if (version != 0x0304) { message.AddRange(new byte[] { 14, 0, 0, 0 }); }
            return new byte[] { 22, 3, 3, 0, (byte)message.Count }.Concat(message).ToArray();
        }
    }
}
