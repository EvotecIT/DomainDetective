using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Threading;
using System.Threading.Tasks;
using DomainDetective.Helpers;

namespace DomainDetective.Tests;

public sealed class TestSentCertificateChain : IDisposable {
    private readonly X509Certificate2 _root;
    private readonly X509Certificate2 _upper;
    private readonly X509Certificate2 _lower;
    private readonly X509Certificate2 _leaf;

    public TestSentCertificateChain() {
        _root = Issue("Test Root", null);
        _upper = Issue("Test Upper CA", _root);
        _lower = Issue("Test Lower CA", _upper);
        _leaf = Issue("www.example.test", _lower);
    }

    [Theory]
    [InlineData("leaf", "CN=Test Lower CA")]
    [InlineData("leaf lower", "CN=Test Upper CA")]
    [InlineData("leaf upper", "CN=Test Lower CA")]
    [InlineData("leaf lower upper", null)]
    [InlineData("leaf upper lower", null)] // Clients sort the certificates themselves.
    [InlineData("leaf lower upper root", null)]
    public void NamesTheCertificateTheServerLeftOut(string sent, string? missing) =>
        Assert.Equal(missing, SentCertificateChain.FindMissingIntermediate(Encode(sent), new[] { _leaf, _lower, _upper, _root }, _ => false));

    [Fact]
    public void CrossSignedCertificateOfATrustedRootIsNotMissing() =>
        Assert.Null(SentCertificateChain.FindMissingIntermediate(Encode("leaf lower"), new[] { _leaf, _lower, _upper, _root }, certificate => certificate.Subject == _upper.Subject));

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void RenewedCaKeyUnderTheSameNameIsNotTakenForARoot(bool sendsRenewed) {
        using X509Certificate2 previous = Issue("Test Rollover CA", _root);
        using X509Certificate2 renewed = Issue("Test Rollover CA", previous);
        using X509Certificate2 leaf = Issue("www.example.test", renewed);
        byte[][] sent = sendsRenewed ? new[] { leaf.RawData, renewed.RawData } : new[] { leaf.RawData };
        Assert.Equal("CN=Test Rollover CA", SentCertificateChain.FindMissingIntermediate(sent, new[] { leaf, renewed, previous, _root }, _ => false));
        Assert.Null(SentCertificateChain.FindMissingIntermediate(new[] { leaf.RawData, renewed.RawData, previous.RawData }, new[] { leaf, renewed, previous, _root }, _ => false));
    }

    [Fact]
    public void NothingIsClaimedWithoutEvidence() {
        // Another certificate than the one the chain was built for, such as RSA beside ECDSA.
        Assert.Null(SentCertificateChain.FindMissingIntermediate(Encode("leaf"), new[] { _root }, _ => false));
        Assert.Null(SentCertificateChain.FindMissingIntermediate(new[] { new byte[] { 1, 2, 3 } }, new[] { _leaf, _lower }, _ => false));
        Assert.Null(SentCertificateChain.FindMissingIntermediate(Array.Empty<byte[]>(), new[] { _leaf, _lower }, _ => false));
    }

    [Fact]
    public async Task ProbeReadsTheCertificatesFromTheTls12Answer() {
        byte[] answer = Answer(Encode("leaf lower"));
        var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        int port = ((IPEndPoint)listener.LocalEndpoint).Port;
        using var guard = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        var server = Task.Run(async () => {
            for (int connection = 0; connection < 4; connection++) {
                using var client = await listener.AcceptTcpClientAsync();
                var stream = client.GetStream();
                var hello = new byte[8192];
                if (await stream.ReadAsync(hello, 0, hello.Length, guard.Token) == 0) { continue; }
                await stream.WriteAsync(answer, 0, answer.Length, guard.Token);
                while (await stream.ReadAsync(hello, 0, hello.Length, guard.Token) > 0) { }
            }
        });
        try {
            PostQuantumKeyExchange result = await TlsHelloProbe.ProbeAsync(async ct => {
                var tcp = new TcpClient(AddressFamily.InterNetwork);
                await tcp.ConnectAsync(IPAddress.Loopback, port).WaitWithCancellation(ct);
                return (tcp, tcp.GetStream());
            }, "localhost", TimeSpan.FromSeconds(10), probeVersions: true, guard.Token);

            Assert.True(result.SupportsTls12);
            Assert.Equal(Encode("leaf lower"), result.SentCertificates);
        } finally {
            guard.Cancel();
            listener.Stop();
            try { await server; } catch (Exception ex) when (ex is IOException or SocketException or OperationCanceledException or ObjectDisposedException) { }
        }
    }

    [Fact]
    public void CertificateListWithWrongLengthsIsIgnored() {
        byte[] answer = Answer(Encode("leaf"));
        int listLength = 5 + 4 + 38 + 4; // record header, ServerHello, Certificate header
        answer[listLength + 2]++;
        TlsServerFlight flight = TlsServerFlight.TryParse(answer, answer.Length)!;
        Assert.Equal(TlsServerFlightKind.ServerHello, flight.Kind);
        Assert.Null(flight.Certificates);
    }

    public void Dispose() {
        foreach (var certificate in new[] { _root, _upper, _lower, _leaf }) certificate.Dispose();
    }

    private byte[][] Encode(string names) => names.Split(' ').Select(name => name switch {
        "leaf" => _leaf, "lower" => _lower, "upper" => _upper, _ => _root
    }).Select(certificate => certificate.RawData).ToArray();

    /// <summary>ServerHello, Certificate and ServerHelloDone of a TLS 1.2 server, in one record.</summary>
    private static byte[] Answer(byte[][] certificates) {
        byte[] list = certificates.SelectMany(certificate => Length(certificate.Length, 3).Concat(certificate)).ToArray();
        byte[] hello = new byte[] { 3, 3 }.Concat(new byte[33]).Concat(new byte[] { 0x00, 0x9C, 0 }).ToArray();
        byte[] messages = Message(2, hello).Concat(Message(11, Length(list.Length, 3).Concat(list).ToArray())).Concat(Message(14, Array.Empty<byte>())).ToArray();
        return new byte[] { 22, 3, 3 }.Concat(Length(messages.Length, 2)).Concat(messages).ToArray();
    }

    private static byte[] Message(byte type, byte[] body) => new[] { type }.Concat(Length(body.Length, 3)).Concat(body).ToArray();

    private static byte[] Length(int value, int bytes) => Enumerable.Range(1, bytes).Select(index => (byte)(value >> 8 * (bytes - index))).ToArray();

    private static X509Certificate2 Issue(string name, X509Certificate2? issuer) {
        using ECDsa key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var request = new CertificateRequest("CN=" + name, key, HashAlgorithmName.SHA256);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(!name.StartsWith("www"), false, 0, true));
        var keyId = new X509SubjectKeyIdentifierExtension(request.PublicKey, false);
        request.CertificateExtensions.Add(keyId);
        if (issuer != null) {
            // AuthorityKeyIdentifier with only the key identifier, [0] IMPLICIT.
            byte[] id = issuer.Extensions.OfType<X509SubjectKeyIdentifierExtension>().Single().RawData.Skip(2).ToArray();
            request.CertificateExtensions.Add(new X509Extension("2.5.29.35", new byte[] { 0x30, (byte)(id.Length + 2), 0x80, (byte)id.Length }.Concat(id).ToArray(), false));
        }
        DateTimeOffset now = DateTimeOffset.UtcNow;
        if (issuer == null) return request.CreateSelfSigned(now.AddDays(-1), now.AddDays(30));
        using X509Certificate2 certificate = request.Create(issuer, issuer.NotBefore, issuer.NotAfter, Guid.NewGuid().ToByteArray());
        return certificate.CopyWithPrivateKey(key);
    }
}
