using DnsClientX;
using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Threading;

namespace DomainDetective.Tests;

/// <summary>Asks real sockets on the loopback address, so the DNS client itself takes part.</summary>
public class TestDnsPropagationServers {
    private static readonly PublicDnsEntry[] Loopback = { new() { IPAddress = IPAddress.Loopback } };

    [Theory]
    [InlineData(2, DnsResponseCode.ServerFailure, false, "SERVFAIL")]
    [InlineData(3, DnsResponseCode.NXDomain, true, "NXDOMAIN")]
    [InlineData(5, DnsResponseCode.Refused, false, "REFUSED")]
    [InlineData(0, DnsResponseCode.NoError, true, "no A records")]
    public async Task AReplyWithoutRecordsKeepsItsReason(int code, DnsResponseCode status, bool answered, string reason) {
        using var server = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
        using var stop = new CancellationTokenSource();
        Task serving = ServeAsync(server, code, stop.Token);
        var analysis = new DnsPropagationAnalysis { QueryPort = ((IPEndPoint)server.Client.LocalEndPoint!).Port };

        var result = Assert.Single(await analysis.QueryAsync("example.com", DnsRecordType.A, Loopback));
        stop.Cancel();
        server.Dispose();
        await serving;

        Assert.False(result.Success);
        Assert.Equal(status, result.Status);
        Assert.Equal(answered, result.Answered);
        Assert.Contains(reason, result.Error, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task CancellationInterruptsAServerThatNeverAnswers() {
        using var silent = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
        var analysis = new DnsPropagationAnalysis { QueryPort = ((IPEndPoint)silent.Client.LocalEndPoint!).Port };
        using var cancel = new CancellationTokenSource(TimeSpan.FromMilliseconds(200));
        var watch = Stopwatch.StartNew();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => analysis.QueryAsync("example.com", DnsRecordType.A, Loopback, cancel.Token));

        // The client gives up by itself after two seconds or more.
        Assert.InRange(watch.Elapsed, TimeSpan.Zero, TimeSpan.FromSeconds(1.5));
    }

    [Fact]
    public async Task TheDefaultRunIsSmallAndBounded() {
        int current = 0, maximum = 0;
        var analysis = new DnsPropagationAnalysis {
            DnsQueryOverride = async (_, _, _, token) => {
                int active = Interlocked.Increment(ref current);
                int seen;
                while (active > (seen = Volatile.Read(ref maximum)) && Interlocked.CompareExchange(ref maximum, active, seen) != seen) { }
                await Task.Delay(20, token);
                Interlocked.Decrement(ref current);
                return new[] { "192.0.2.1" };
            }
        };
        analysis.LoadDefaultServers();
        Assert.InRange(analysis.Servers.Count, 20, 60);
        Assert.True(analysis.Servers.Select(static server => server.Country).Distinct().Count() >= 5);

        analysis.LoadBuiltinServers();
        await analysis.QueryAsync("example.com", DnsRecordType.A, analysis.Servers.Take(200));
        Assert.InRange(maximum, 2, DnsPropagationAnalysis.DefaultMaxParallelism);
    }

    private static async Task ServeAsync(UdpClient server, int code, CancellationToken token) {
        try {
            while (!token.IsCancellationRequested) {
                var query = await server.ReceiveAsync();
                int end = 12;
                while (query.Buffer[end] != 0) { end += query.Buffer[end] + 1; }
                byte[] reply = query.Buffer.Take(end + 5).ToArray();
                reply[2] = 0x81;
                reply[3] = (byte)(0x80 | code);
                Array.Clear(reply, 6, 6); // No answer, authority or additional records.
                await Task.Delay(150, token); // A resolver on another continent is this far away.
                await server.SendAsync(reply, reply.Length, query.RemoteEndPoint);
            }
        } catch (OperationCanceledException) {
        } catch (ObjectDisposedException) {
        } catch (SocketException) {
        }
    }
}
