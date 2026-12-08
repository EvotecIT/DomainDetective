using System;
using System.Collections.Generic;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Threading;
using System.Threading.Tasks;

namespace DomainDetective.Tests;

/// <summary>
/// Post-quantum key exchange probe. The recorded flights in Data/tls are real server answers to the probe's ClientHello:
/// www.cloudflare.com (X25519MLKEM768), github.com (X25519, and a HelloRetryRequest when only the hybrid share is sent),
/// badssl.com (TLS 1.2 with ECDHE) and github.com refusing TLS 1.0.
/// </summary>
public class TestPostQuantumKeyExchange {
    [Theory]
    [InlineData("cloudflare-x25519mlkem768", PostQuantumKeyExchangeStatus.Supported, "X25519MLKEM768", "TLS 1.3", false)]
    [InlineData("github-x25519", PostQuantumKeyExchangeStatus.NotSupported, "X25519", "TLS 1.3", false)]
    [InlineData("github-hello-retry-x25519", PostQuantumKeyExchangeStatus.NotSupported, "X25519", "TLS 1.3", true)]
    [InlineData("badssl-tls12-ecdhe", PostQuantumKeyExchangeStatus.NotSupported, "secp256r1", "TLS 1.2", false)]
    public void FromFlights_RecordedServerAnswer_ReportsSelectedGroupAndVerdict(string recording, PostQuantumKeyExchangeStatus status,
        string group, string version, bool helloRetry) {
        byte[] bytes = Recorded(recording);
        TlsServerFlight? flight = TlsServerFlight.TryParse(bytes, bytes.Length);

        Assert.NotNull(flight);
        PostQuantumKeyExchange result = PostQuantumKeyExchange.FromFlights(flight!, null);
        Assert.Equal(status, result.Status);
        Assert.Equal(group, result.SelectedGroup);
        Assert.Equal(version, result.NegotiatedVersion);
        Assert.Equal(helloRetry, result.HelloRetryRequested);
        Assert.False(result.HybridHelloRejected);
    }

    [Fact]
    public void TryParse_ServerHelloSplitAcrossReads_WaitsForTheWholeRecord() {
        byte[] bytes = Recorded("cloudflare-x25519mlkem768");
        for (int length = 0; length < bytes.Length; length++) {
            Assert.Null(TlsServerFlight.TryParse(bytes, length));
        }
        Assert.Equal(TlsServerFlightKind.ServerHello, TlsServerFlight.TryParse(bytes, bytes.Length)!.Kind);
    }

    [Theory]
    [InlineData("github-tls10-rejected", TlsClientHello.Tls10, false)]
    [InlineData("badssl-tls12-ecdhe", TlsClientHello.Tls12, true)]
    [InlineData("badssl-tls12-ecdhe", TlsClientHello.Tls13, false)]
    public void VersionVerdict_RecordedAnswer_SettlesTheOfferedVersion(string recording, ushort version, bool expected) {
        byte[] bytes = Recorded(recording);
        Assert.Equal(expected, TlsHelloProbe.VersionVerdict(TlsServerFlight.TryParse(bytes, bytes.Length)!, version));
    }

    [Theory]
    [InlineData(40)] // handshake_failure: may be our cipher suites, not the version
    [InlineData(71)] // insufficient_security
    public void VersionVerdict_AlertOtherThanProtocolVersion_StaysUnknown(byte alert) {
        byte[] bytes = { 0x15, 0x03, 0x03, 0x00, 0x02, 0x02, alert };
        Assert.Null(TlsHelloProbe.VersionVerdict(TlsServerFlight.TryParse(bytes, bytes.Length)!, TlsClientHello.Tls12));
    }

    [Theory]
    [InlineData("bücher.example", "xn--bcher-kva.example")]
    [InlineData(" www.example.com. ", "www.example.com")]
    [InlineData("192.0.2.1", null)]
    [InlineData("[2001:db8::1]", null)]
    public void SniName_HostName_IsSentAsAsciiDnsName(string serverName, string? expected) {
        Assert.Equal(expected, TlsClientHello.SniName(serverName));
    }

    [Fact]
    public void VersionVerdict_ClosedWithoutAlert_StaysUnknown() {
        var closed = TlsServerFlight.Unanswered(TlsServerFlightKind.Closed, "closed");
        Assert.Null(TlsHelloProbe.VersionVerdict(closed, TlsClientHello.Tls10));
    }

    [Fact]
    public async Task ProbeAsync_ServerFailsHybridHello_RetriesClassicalAndReportsRejection() {
        byte[] classicalAnswer = Recorded("github-x25519");
        var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        int port = ((IPEndPoint)listener.LocalEndpoint).Port;
        using var guard = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        var offers = new List<Dictionary<int, byte[]>>();
        var server = Task.Run(async () => {
            for (int attempt = 0; attempt < 2; attempt++) {
                using var client = await listener.AcceptTcpClientAsync();
                using var stream = client.GetStream();
                offers.Add(await ReadKeySharesAsync(stream, guard.Token));
                if (attempt == 0) {
                    // handshake_failure, as some middleboxes answer the larger hybrid ClientHello.
                    await stream.WriteAsync(new byte[] { 0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x28 }, 0, 7, guard.Token);
                    continue;
                }
                for (int offset = 0; offset < classicalAnswer.Length; offset += 40) {
                    await stream.WriteAsync(classicalAnswer, offset, Math.Min(40, classicalAnswer.Length - offset), guard.Token);
                    await stream.FlushAsync(guard.Token);
                    await Task.Delay(5, guard.Token);
                }
            }
        });
        try {
            PostQuantumKeyExchange result = await TlsHelloProbe.ProbeAsync(async ct => {
                var tcp = new TcpClient(AddressFamily.InterNetwork);
                await tcp.ConnectAsync(IPAddress.Loopback, port).WaitWithCancellation(ct);
                return (tcp, tcp.GetStream());
            }, "localhost", TimeSpan.FromSeconds(10), probeVersions: false, guard.Token);
            await server;

            Assert.Equal(PostQuantumKeyExchangeStatus.NotSupported, result.Status);
            Assert.True(result.HybridHelloRejected);
            Assert.Equal("X25519", result.SelectedGroup);
            Assert.Contains("handshake_failure", result.Detail);
            // The first hello carries the browser-shaped hybrid share (ML-KEM-768 key then X25519); the retry is classical.
            Assert.Equal(1184 + 32, offers[0][TlsNamedGroups.X25519MlKem768].Length);
            Assert.False(offers[1].ContainsKey(TlsNamedGroups.X25519MlKem768));
            Assert.Equal(32, offers[1][TlsNamedGroups.X25519].Length);
        } finally {
            guard.Cancel();
            listener.Stop();
        }
    }

[Fact]
    public void FromFlights_ConnectionFailedBeforeHybridHello_IsNotARejection() {
        byte[] classical = Recorded("github-x25519");
        var neverSent = TlsServerFlight.Unanswered(TlsServerFlightKind.None, "the connection failed: refused", helloSent: false);

        PostQuantumKeyExchange result = PostQuantumKeyExchange.FromFlights(neverSent, TlsServerFlight.TryParse(classical, classical.Length));

        Assert.Equal(PostQuantumKeyExchangeStatus.Unknown, result.Status);
        Assert.False(result.HybridHelloRejected);
    }

    [Fact]
    public async Task ProbeAsync_CancelledWhileWaitingForTheServer_ThrowsCancellation() {
        var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        int port = ((IPEndPoint)listener.LocalEndpoint).Port;
        using var cancel = new CancellationTokenSource();
        // The server accepts and never answers, so the probe is blocked reading when the caller cancels.
        var server = Task.Run(async () => {
            using var client = await listener.AcceptTcpClientAsync();
            cancel.CancelAfter(200);
            await Task.Delay(TimeSpan.FromSeconds(10)).ContinueWith(static _ => { });
        });
        try {
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => TlsHelloProbe.ProbeAsync(async ct => {
                var tcp = new TcpClient(AddressFamily.InterNetwork);
                await tcp.ConnectAsync(IPAddress.Loopback, port).WaitWithCancellation(ct);
                return (tcp, tcp.GetStream());
            }, "localhost", TimeSpan.FromSeconds(30), probeVersions: false, cancel.Token));
        } finally {
            listener.Stop();
        }
    }

    [Fact]
    public void WithConfirmedVersions_SslStreamNegotiatedWhatTheRawProbeMissed_CountsIt() {
        PostQuantumKeyExchange raw = PostQuantumKeyExchange.NotEvaluated.WithVersions(true, null, false, false);

        PostQuantumKeyExchange merged = CertificateAnalysis.WithConfirmedVersions(raw, tls13: true, tls12: true, tls11: false, tls10: false);

        Assert.Equal(new[] { "TLS 1.3", "TLS 1.2" }, merged.TlsVersionsOffered);
        Assert.True(merged.Tls12OrOlderOffered);
        Assert.True(merged.TlsVersionsComplete);
        // A failed SslStream handshake proves nothing, so an unsettled raw answer stays unknown.
        Assert.Null(CertificateAnalysis.WithConfirmedVersions(raw, tls13: true, tls12: false, tls11: false, tls10: false).Tls12OrOlderOffered);
    }

[Fact]
    public void OfferedVersions_RawHelloNegotiatedTls13_ListsItBesideTheProtocolProbe() {
        byte[] bytes = Recorded("cloudflare-x25519mlkem768");
        PostQuantumKeyExchange pq = PostQuantumKeyExchange.FromFlights(TlsServerFlight.TryParse(bytes, bytes.Length)!, null);
        // A local stack without TLS 1.3, as on .NET Framework, only confirmed TLS 1.2.
        var result = new MailTlsAnalysis.TlsResult { SupportsTls12 = true };

        Assert.Equal(new[] { "TLS 1.3", "TLS 1.2" }, MailTlsAnalysis.OfferedVersions(result, pq));
    }

#if NET10_0_OR_GREATER
    [MlDsaFact]
    public void FromCertificate_MlDsaKey_IsPostQuantum() {
#pragma warning disable SYSLIB5006 // ML-DSA is marked experimental in .NET 10.
        using var key = System.Security.Cryptography.MLDsa.GenerateKey(System.Security.Cryptography.MLDsaAlgorithm.MLDsa65);
        var request = new System.Security.Cryptography.X509Certificates.CertificateRequest("CN=pq.example", key);
#pragma warning restore SYSLIB5006
        using var certificate = request.CreateSelfSigned(DateTimeOffset.UtcNow, DateTimeOffset.UtcNow.AddDays(1));

        CertificateKeyDescription description = CertificateKeyDescription.FromCertificate(certificate);

        Assert.True(description.IsPostQuantum);
        Assert.Equal("ML-DSA-65", description.DisplayName);
    }

    /// <summary>Runs only where the platform crypto provider implements ML-DSA (not macOS today).</summary>
    private sealed class MlDsaFactAttribute : FactAttribute {
        public MlDsaFactAttribute() {
#pragma warning disable SYSLIB5006
            if (!System.Security.Cryptography.MLDsa.IsSupported) { Skip = "ML-DSA is not available on this platform."; }
#pragma warning restore SYSLIB5006
        }
    }
#endif

    [IntegrationFact]
    public async Task AnalyzeUrl_LiveEndpoints_ReportPostQuantumSupportAndTheClassicalAlternative() {
        using var supporting = new CertificateAnalysis();
        await supporting.AnalyzeUrl("https://www.cloudflare.com", 443, new InternalLogger());
        using var classical = new CertificateAnalysis();
        await classical.AnalyzeUrl("https://github.com", 443, new InternalLogger());

        Assert.Equal(PostQuantumKeyExchangeStatus.Supported, supporting.PostQuantumKeyExchange.Status);
        Assert.Equal("X25519MLKEM768", supporting.PostQuantumKeyExchange.SelectedGroup);
        Assert.Equal(PostQuantumKeyExchangeStatus.NotSupported, classical.PostQuantumKeyExchange.Status);
        Assert.Equal("TLS 1.3", classical.PostQuantumKeyExchange.NegotiatedVersion);
        Assert.False(classical.PostQuantumKeyExchange.HybridHelloRejected);
        foreach (var analysis in new[] { supporting, classical }) {
            Assert.True(analysis.PostQuantumKeyExchange.TlsVersionsComplete);
            Assert.Contains("TLS 1.3", analysis.PostQuantumKeyExchange.TlsVersionsOffered);
            Assert.False(analysis.PostQuantumKeyExchange.CertificateKeyPostQuantum);
            Assert.False(string.IsNullOrEmpty(analysis.PostQuantumKeyExchange.CertificateKey));
            // The raw hellos settle TLS 1.0 and 1.1 even where the local TLS stack refuses to offer them.
            Assert.True(analysis.LegacyProtocolSupportComplete);
        }
    }

    internal static byte[] Recorded(string name) {
        string hex = File.ReadAllText(Path.Combine(AppContext.BaseDirectory, "Data", "tls", name + ".hex")).Trim();
        var bytes = new byte[hex.Length / 2];
        for (int i = 0; i < bytes.Length; i++) {
            bytes[i] = Convert.ToByte(hex.Substring(i * 2, 2), 16);
        }
        return bytes;
    }

    // Reads one ClientHello record and returns its key shares by group (RFC 8446 section 4.2.8).
    private static async Task<Dictionary<int, byte[]>> ReadKeySharesAsync(Stream stream, CancellationToken token) {
        var header = new byte[5];
        await ReadFullyAsync(stream, header, token);
        var body = new byte[(header[3] << 8) | header[4]];
        await ReadFullyAsync(stream, body, token);
        int p = 4 + 2 + 32;
        p += 1 + body[p];
        p += 2 + ((body[p] << 8) | body[p + 1]);
        p += 1 + body[p];
        int end = p + 2 + ((body[p] << 8) | body[p + 1]);
        p += 2;
        var shares = new Dictionary<int, byte[]>();
        while (p + 4 <= end) {
            int type = (body[p] << 8) | body[p + 1];
            int length = (body[p + 2] << 8) | body[p + 3];
            if (type == 0x0033) {
                int q = p + 6;
                while (q < p + 4 + length) {
                    int group = (body[q] << 8) | body[q + 1];
                    int size = (body[q + 2] << 8) | body[q + 3];
                    var key = new byte[size];
                    Buffer.BlockCopy(body, q + 4, key, 0, size);
                    shares[group] = key;
                    q += 4 + size;
                }
            }
            p += 4 + length;
        }
        return shares;
    }

    private static async Task ReadFullyAsync(Stream stream, byte[] bytes, CancellationToken token) {
        int offset = 0;
        while (offset < bytes.Length) {
            int read = await stream.ReadAsync(bytes, offset, bytes.Length - offset, token);
            if (read == 0) { throw new EndOfStreamException("The ClientHello ended before its declared length."); }
            offset += read;
        }
    }
}
