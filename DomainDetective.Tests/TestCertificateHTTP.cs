using System;
using System.Diagnostics;
using System.Net.Http;
using System.Threading.Tasks;
using System.IO;
using System.Net;
using Xunit.Sdk;
using System.Net.Sockets;
using System.Net.Security;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using DnsClientX;
using DomainDetective.Tests.Fixtures;

namespace DomainDetective.Tests {
    public class TestCertificateHTTP {
        [Fact]
        public async Task RedirectEvidenceRetainsEveryFollowedHostInOrder() {
            var analysis = new CertificateAnalysis();
            var handler = new RedirectSequenceHandler();
            using var client = new HttpClient(handler);

            using HttpResponseMessage response = await analysis.SendWithRedirectEvidenceAsync(
                client,
                new Uri("https://origin.example/start"),
                CancellationToken.None);

            Assert.Equal(HttpStatusCode.OK, response.StatusCode);
            Assert.Equal(
                new[] { "edge.azurefd.net", "origin.example", "edge.azurefd.net", "final.example" },
                analysis.RedirectTargets);
            Assert.Equal(
                new[] { "origin.example", "edge.azurefd.net", "origin.example", "edge.azurefd.net", "final.example" },
                handler.RequestHosts);
        }

        [Fact]
        public async Task MultipleChoicesLocationIsFollowedAndRetainedAsEvidence() {
            var analysis = new CertificateAnalysis();
            var handler = new MultipleChoicesRedirectHandler();
            using var client = new HttpClient(handler);

            using HttpResponseMessage response = await analysis.SendWithRedirectEvidenceAsync(
                client,
                new Uri("https://origin.example/start"),
                CancellationToken.None);

            Assert.Equal(HttpStatusCode.OK, response.StatusCode);
            Assert.Equal(new[] { "selected.example" }, analysis.RedirectTargets);
            Assert.Equal(new[] { "origin.example", "selected.example" }, handler.RequestHosts);
        }

        [Fact]
        public async Task HttpsRedirectDowngradeIsRetainedAsEvidenceButNotFollowed() {
            var analysis = new CertificateAnalysis();
            var handler = new HttpsDowngradeRedirectHandler();
            using var client = new HttpClient(handler);

            HttpRequestException exception = await Assert.ThrowsAsync<HttpRequestException>(() =>
                analysis.SendWithRedirectEvidenceAsync(
                    client,
                    new Uri("https://secure.example/start"),
                    CancellationToken.None));

            Assert.Contains("downgrade", exception.Message, StringComparison.OrdinalIgnoreCase);
            Assert.Equal(new[] { "https://secure.example/start" }, handler.RequestUris);
            Assert.Equal(new[] { "plain.example" }, analysis.RedirectTargets);
        }

        [Fact]
        public async Task RedirectChainUsesOneTimeoutBudget() {
            var analysis = new CertificateAnalysis();
            var handler = new SlowRedirectSequenceHandler();
            using var client = new HttpClient(handler) { Timeout = TimeSpan.FromSeconds(3) };
            var stopwatch = Stopwatch.StartNew();

            await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
                analysis.SendWithRedirectEvidenceAsync(
                    client,
                    new Uri("https://origin.example/start"),
                    CancellationToken.None));
            stopwatch.Stop();

            Assert.InRange(handler.RequestCount, 1, 3);
            Assert.True(
                stopwatch.Elapsed < TimeSpan.FromSeconds(6),
                $"Redirect chain exceeded one timeout budget: {stopwatch.Elapsed}.");
        }

        [Fact]
        public async Task RedirectHeadersAreFollowedWithoutBufferingResponseContent() {
            var analysis = new CertificateAnalysis();
            var handler = new RedirectWithUnbufferableContentHandler();
            using var client = new HttpClient(handler) { Timeout = TimeSpan.FromSeconds(5) };

            using HttpResponseMessage response = await analysis.SendWithRedirectEvidenceAsync(
                client,
                new Uri("https://origin.example/start"),
                CancellationToken.None);

            Assert.Equal(HttpStatusCode.OK, response.StatusCode);
            Assert.Equal(2, handler.RequestCount);
        }

        [Fact]
        public async Task RedirectKeepsOriginPeerAddress() {
            var analysis = new CertificateAnalysis();
            var handler = new RemoteAddressRedirectHandler(analysis);
            using var client = new HttpClient(handler) { Timeout = TimeSpan.FromSeconds(5) };

            using HttpResponseMessage response = await analysis.SendWithRedirectEvidenceAsync(
                client,
                new Uri("https://origin.example/start"),
                CancellationToken.None);

            Assert.Equal(HttpStatusCode.OK, response.StatusCode);
            Assert.Equal(IPAddress.Loopback, analysis.RemoteAddress);
            Assert.Equal(2, handler.RequestCount);
        }

        [Fact]
        public async Task FullHttpProbeCapturesOriginRemoteAddress() {
            using var cert = CreateSelfSigned("localhost");
            var server = new TcpListenerFixture((l, t) => Task.Run(() => RunServer(l, cert, SslProtocols.Tls12, t), t));
            await server.InitializeAsync();

            try {
                var health = new DomainHealthCheck();
                using var analysis = health.CertificateAnalysis;
                analysis.CtLogQueryOverride = _ => Task.FromResult("[]");

                await health.VerifyWebsiteCertificate("localhost", server.Port);

                Assert.Equal(analysis.Url, DomainDetective.Views.Converters.Convert(analysis).Subject);
                Assert.True(analysis.IsReachable);
                Assert.Equal(IPAddress.Loopback, analysis.RemoteAddress);
                Assert.NotNull(analysis.Certificate);
            } finally {
                await server.DisposeAsync();
            }
        }

        [Fact]
        public async Task CertificateIsCheckedWhenOnlyTheRedirectTargetFails() {
            using var cert = CreateSelfSigned("localhost");
            string target = $"Location: https://localhost:{PortHelper.GetFreePort()}/";
            var server = new TcpListenerFixture((l, t) => Task.Run(() =>
                RunServer(l, cert, SslProtocols.Tls12, t, "HTTP/1.1 302 Found", new[] { target }), t));
            await server.InitializeAsync();
            try {
                var analysis = new CertificateAnalysis { CtLogQueryOverride = _ => Task.FromResult("[]") };
                await analysis.AnalyzeUrl("https://localhost/", server.Port, new InternalLogger());
                Assert.False(analysis.IsReachable);
                Assert.False(string.IsNullOrEmpty(analysis.FailureReason));
                Assert.NotNull(analysis.Certificate);
                Assert.True(analysis.DaysToExpire > 0);
            } finally {
                await server.DisposeAsync();
            }
        }

#if NET472
        [Fact]
        public async Task FrameworkFullHttpUsesCertificateFromHttpConnection() {
            using var peerOnlyCertificate = CreateSelfSigned("peer-only.invalid");
            using var httpCertificate = CreateSelfSigned("localhost");
            var server = new TcpListenerFixture((listener, token) => Task.Run(
                () => RunFrameworkPairedCertificateServer(
                    listener,
                    peerOnlyCertificate,
                    httpCertificate,
                    token),
                token));
            await server.InitializeAsync();

            try {
                var analysis = new CertificateAnalysis {
                    CaptureExtendedMetadata = false,
                    CaptureTlsDetails = false
                };

                await analysis.AnalyzeUrl("https://localhost", server.Port, new InternalLogger());

                Assert.True(analysis.IsReachable);
                Assert.Equal(IPAddress.Loopback, analysis.RemoteAddress);
                Assert.Equal(httpCertificate.Thumbprint, analysis.Certificate?.Thumbprint);
                Assert.NotEqual(peerOnlyCertificate.Thumbprint, analysis.Certificate?.Thumbprint);
            } finally {
                await server.DisposeAsync();
            }
        }
#endif

        [Fact]
        public async Task DirectConnectorDisposesClientWhenConnectFails() {
            var client = new CountingTcpClient();
            var analysis = new CertificateAnalysis {
                TcpClientFactory = _ => client
            };

            await Assert.ThrowsAnyAsync<SocketException>(() =>
                analysis.ConnectDirectAsync(
                    IPAddress.Loopback.ToString(),
                    PortHelper.GetFreePort(),
                    CancellationToken.None));

            Assert.Equal(1, client.DisposeCount);
        }

#if NET8_0_OR_GREATER
        [Fact]
        public async Task FullHttpProbeCapturesPinnedRemoteAddress() {
            using var cert = CreateSelfSigned("service.invalid");
            var server = new TcpListenerFixture((l, t) => Task.Run(() => RunServer(l, cert, SslProtocols.Tls12, t), t));
            await server.InitializeAsync();

            try {
                var logger = new InternalLogger();
                var analysis = new CertificateAnalysis {
                    CtLogQueryOverride = _ => Task.FromResult("[]"),
                    OutboundAddressResolver = (_, _) => Task.FromResult<IReadOnlyList<IPAddress>>(new[] { IPAddress.Loopback })
                };

                await analysis.AnalyzeUrl("https://service.invalid", server.Port, logger);

                Assert.True(analysis.IsReachable);
                Assert.Equal(IPAddress.Loopback, analysis.RemoteAddress);
                Assert.NotNull(analysis.Certificate);
            } finally {
                await server.DisposeAsync();
            }
        }

#endif

        [Fact]
        public async Task UnreachableHostSetsIsReachableFalse() {
            var logger = new InternalLogger();
            var analysis = new CertificateAnalysis { CtLogQueryOverride = _ => Task.FromResult("[]") };
            await analysis.AnalyzeUrl("https://nonexistent.invalid", 443, logger);
            Assert.False(analysis.IsReachable);
            Assert.Null(analysis.ProtocolVersion);
        }

        [Fact]
        public async Task UnreachableHostLogsExceptionType() {
            var logger = new InternalLogger();
            LogEventArgs? eventArgs = null;
            logger.OnErrorMessage += (_, e) => eventArgs = e;

            var analysis = new CertificateAnalysis { CtLogQueryOverride = _ => Task.FromResult("[]") };
            await analysis.AnalyzeUrl("https://nonexistent.invalid", 443, logger);

            Assert.NotNull(eventArgs);
            Assert.Contains("Exception reaching https://nonexistent.invalid", eventArgs!.FullMessage, StringComparison.OrdinalIgnoreCase);
            Assert.Null(analysis.ProtocolVersion);
        }

        [Fact]
        public void BuildFailureReason_AppendsSocketAndTimeoutMarkers() {
            var socket = new SocketException((int)SocketError.TimedOut);
            var timeout = new TimeoutException("The operation timed out.", socket);
            var http = new HttpRequestException("Unable to connect to the remote server.", timeout);

            string? reason = CertificateAnalysis.BuildFailureReason(http);

            Assert.NotNull(reason);
            Assert.Contains("SocketError:TimedOut", reason, StringComparison.OrdinalIgnoreCase);
            Assert.Contains("FailureKind:Timeout", reason, StringComparison.OrdinalIgnoreCase);
        }

        [Fact]
        public void BuildFailureReason_AppendsCancelledMarkerForCancellation() {
            var cancelled = new TaskCanceledException("Request was cancelled.");
            var http = new HttpRequestException("Request aborted.", cancelled);

            string? reason = CertificateAnalysis.BuildFailureReason(http);

            Assert.NotNull(reason);
            Assert.Contains("FailureKind:Cancelled", reason, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain("FailureKind:Timeout", reason, StringComparison.OrdinalIgnoreCase);
        }

        [Fact]
        public void BuildFailureReason_PrefersTimeoutMarkerOverInnerCancelledMarker() {
            var cancelled = new TaskCanceledException("A task was canceled.");
            var timeout = new TimeoutException("The request timed out.", cancelled);
            var http = new HttpRequestException("Request aborted.", timeout);

            string? reason = CertificateAnalysis.BuildFailureReason(http);

            Assert.NotNull(reason);
            Assert.Contains("The request timed out.", reason, StringComparison.OrdinalIgnoreCase);
            Assert.Contains("FailureKind:Timeout", reason, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain("FailureKind:Cancelled", reason, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain("A task was canceled.", reason, StringComparison.OrdinalIgnoreCase);
        }

        [Fact]
        public void NormalizeProbeException_ConvertsProbeTimeoutCancellationToTimeoutException() {
            using var timeoutCts = new CancellationTokenSource();
            timeoutCts.Cancel();
            var cancelled = new TaskCanceledException("Request was cancelled.");

            Exception normalized = CertificateAnalysis.NormalizeProbeException(
                cancelled,
                CancellationToken.None,
                timeoutCts);

            Assert.IsType<TimeoutException>(normalized);
            Assert.IsType<TaskCanceledException>(normalized.InnerException);
        }

        [Fact]
        public void NormalizeProbeException_PreservesCallerCancellation() {
            using var callerCts = new CancellationTokenSource();
            callerCts.Cancel();
            var cancelled = new OperationCanceledException(callerCts.Token);

            Exception normalized = CertificateAnalysis.NormalizeProbeException(
                cancelled,
                callerCts.Token);

            Assert.Same(cancelled, normalized);
        }

        [Fact]
        public void TlsProbe_NormalizeProbeException_ConvertsProbeTimeoutCancellationToTimeoutException() {
            using var timeoutCts = new CancellationTokenSource();
            timeoutCts.Cancel();
            var cancelled = new TaskCanceledException("TLS probe timed out.");

            Exception normalized = TlsProbe.NormalizeProbeException(
                cancelled,
                CancellationToken.None,
                timeoutCts);

            Assert.IsType<TimeoutException>(normalized);
            Assert.IsType<TaskCanceledException>(normalized.InnerException);
        }

        [Fact]
        public void TlsProbe_NormalizeProbeException_PreservesCallerCancellation() {
            using var callerCts = new CancellationTokenSource();
            callerCts.Cancel();
            var cancelled = new OperationCanceledException(callerCts.Token);

            Exception normalized = TlsProbe.NormalizeProbeException(
                cancelled,
                callerCts.Token);

            Assert.Same(cancelled, normalized);
        }

        [Fact]
        public async Task TlsProbe_CapturesRemoteEndpoint() {
            using var cert = CreateSelfSigned("localhost");
            var server = new TcpListenerFixture((l, t) => Task.Run(() => RunTlsOnlyServer(l, cert, SslProtocols.Tls12, t), t));
            await server.InitializeAsync();

            try {
                using var result = await TlsProbe.ProbeAsync(IPAddress.Loopback, "localhost", server.Port, TimeSpan.FromSeconds(5), CancellationToken.None);

                Assert.Equal(IPAddress.Loopback, result.RemoteAddress);
                Assert.Equal(server.Port, result.RemotePort);
                Assert.NotNull(result.Certificate);
            } finally {
                await server.DisposeAsync();
            }
        }

        [Fact]
        public async Task TlsProbeWithFailureEvidence_ReturnsResultOnSuccess() {
            using var cert = CreateSelfSigned("localhost");
            var server = new TcpListenerFixture((l, t) => Task.Run(() => RunTlsOnlyServer(l, cert, SslProtocols.Tls12, t), t));
            await server.InitializeAsync();

            try {
                using var result = await TlsProbe.ProbeWithFailureEvidenceAsync(IPAddress.Loopback, "localhost", server.Port, TimeSpan.FromSeconds(5), CancellationToken.None);

                Assert.Equal(IPAddress.Loopback, result.RemoteAddress);
                Assert.Equal(server.Port, result.RemotePort);
                Assert.NotNull(result.Certificate);
            } finally {
                await server.DisposeAsync();
            }
        }

        [Fact]
        public void TlsProbe_DefaultResultHasNullEndpointFields() {
            using var result = new TlsProbe.Result();

            Assert.Null(result.RemoteAddress);
            Assert.Null(result.RemotePort);
        }

        [Fact]
        public async Task TlsProbe_ThrowsOnConnectionFailure() {
            var exception = await Assert.ThrowsAsync<SocketException>(() =>
                TlsProbe.ProbeAsyncCore(
                    static () => new TcpClient(AddressFamily.InterNetwork),
                    static (_, _) => Task.FromException(new SocketException((int)SocketError.ConnectionRefused)),
                    "localhost",
                    TimeSpan.FromSeconds(2),
                    CancellationToken.None));

            Assert.Equal(SocketError.ConnectionRefused, exception.SocketErrorCode);
            Assert.Equal(CertificateFailureKind.ConnectionRefused, TlsFailureClassification.Classify(exception));
        }

        [Fact]
        public async Task TlsProbeWithFailureEvidence_CapturesRemoteEndpointOnHandshakeFailure() {
            var server = new TcpListenerFixture(RunTcpCloseServer);
            await server.InitializeAsync();

            try {
                var exception = await Assert.ThrowsAsync<TlsProbe.TlsProbeException>(() =>
                    TlsProbe.ProbeWithFailureEvidenceAsync(IPAddress.Loopback, "localhost", server.Port, TimeSpan.FromSeconds(5), CancellationToken.None));

                Assert.Equal(IPAddress.Loopback, exception.RemoteAddress);
                Assert.Equal(server.Port, exception.RemotePort);
                Assert.Contains(IPAddress.Loopback.ToString(), exception.Message, StringComparison.OrdinalIgnoreCase);
                Assert.Contains(server.Port.ToString(), exception.Message, StringComparison.OrdinalIgnoreCase);
                Assert.NotNull(exception.InnerException);
            } finally {
                await server.DisposeAsync();
            }
        }

        [Fact]
        public async Task TlsProbeWithFailureEvidence_StringHostCapturesRemoteEndpointOnTcpClose() {
            var server = new TcpListenerFixture(RunTcpCloseServer);
            await server.InitializeAsync();

            try {
                var exception = await Assert.ThrowsAsync<TlsProbe.TlsProbeException>(() =>
                    TlsProbe.ProbeWithFailureEvidenceAsync(IPAddress.Loopback.ToString(), server.Port, TimeSpan.FromSeconds(5), CancellationToken.None));

                IPAddress? remoteAddress = exception.RemoteAddress?.IsIPv4MappedToIPv6 == true
                    ? exception.RemoteAddress.MapToIPv4()
                    : exception.RemoteAddress;
                Assert.Equal(IPAddress.Loopback, remoteAddress);
                Assert.Equal(server.Port, exception.RemotePort);
            } finally {
                await server.DisposeAsync();
            }
        }

        [Fact]
        public async Task TlsProbeAsync_KeepsOriginalFailureShapeOnTcpCloseDuringTlsNegotiation() {
            var server = new TcpListenerFixture(RunTcpCloseServer);
            await server.InitializeAsync();

            try {
                var exception = await Assert.ThrowsAnyAsync<Exception>(() =>
                    TlsProbe.ProbeAsync(IPAddress.Loopback, "localhost", server.Port, TimeSpan.FromSeconds(5), CancellationToken.None));

                Assert.IsNotType<TlsProbe.TlsProbeException>(exception);
            } finally {
                await server.DisposeAsync();
            }
        }

        [Fact]
        public async Task TlsProbeAsync_RejectsWhitespaceHostWithArgumentException() {
            await Assert.ThrowsAsync<ArgumentException>(() =>
                TlsProbe.ProbeAsync(" ", 443, TimeSpan.FromSeconds(1), CancellationToken.None));
        }

        [Fact]
        public void BuildFailureReason_AppendsTlsHandshakeMarkerForAuthenticationFailure() {
            var handshake = new AuthenticationException("TLS handshake failed.");

            string? reason = CertificateAnalysis.BuildFailureReason(handshake);

            Assert.NotNull(reason);
            Assert.Contains("FailureKind:TlsHandshake", reason, StringComparison.OrdinalIgnoreCase);
        }

#if NET8_0_OR_GREATER
        [Fact]
        public void BuildFailureReason_AppendsHttpRequestErrorMarker() {
            var http = new HttpRequestException(
                HttpRequestError.NameResolutionError,
                "Name resolution failed.",
                null,
                null);

            string? reason = CertificateAnalysis.BuildFailureReason(http);

            Assert.NotNull(reason);
            Assert.Contains("HttpRequestError:NameResolutionError", reason, StringComparison.OrdinalIgnoreCase);
            Assert.Contains("FailureKind:NameResolution", reason, StringComparison.OrdinalIgnoreCase);
        }
#endif

        [Fact]
        public void BuildFailureLogMessage_UsesCompactSummaryForConnectivityFailures() {
            var timeout = new TimeoutException("The operation timed out.");
            var http = new HttpRequestException("Unable to connect to the remote server.", timeout);

            string message = CertificateAnalysis.BuildFailureLogMessage(http);

            Assert.Equal(CertificateAnalysis.BuildFailureReason(http), message);
            Assert.DoesNotContain(Environment.NewLine + "   at ", message, StringComparison.Ordinal);
        }

        [Fact]
        public void BuildFailureLogMessage_PreservesDetailedUnexpectedExceptions() {
            var exception = new InvalidOperationException("Unexpected parser state.");

            string message = CertificateAnalysis.BuildFailureLogMessage(exception);

            Assert.Equal(exception.ToString(), message);
        }

        [Fact]
        public async Task ValidHostSetsProtocolVersion() {
            var logger = new InternalLogger();
            var analysis = new CertificateAnalysis { CtLogQueryOverride = _ => Task.FromResult("[]") };
            await analysis.AnalyzeUrl("https://www.google.com", 443, logger);
            if (!analysis.IsReachable) {
                return;
            }
            Assert.True(analysis.ProtocolVersion?.Major >= 1);
            Assert.Equal(analysis.ProtocolVersion >= new Version(2, 0), analysis.Http2Supported);
            if (analysis.ProtocolVersion >= new Version(3, 0)) {
                Assert.True(analysis.Http3Supported);
            }
        }

        [Fact]
        public async Task ValidCertificateProvidesExpirationInfo() {
            var logger = new InternalLogger();
            var analysis = new CertificateAnalysis { CtLogQueryOverride = _ => Task.FromResult("[]") };
            await analysis.AnalyzeUrl("https://www.google.com", 443, logger);
            if (!analysis.IsReachable) {
                return;
            }
            Assert.True(analysis.DaysValid > 0);
            Assert.Equal(analysis.DaysToExpire < 0, analysis.IsExpired);
        }

        [Fact]
        public async Task ValidCertificateIsNotSelfSigned() {
            var logger = new InternalLogger();
            var analysis = new CertificateAnalysis { CtLogQueryOverride = _ => Task.FromResult("[]") };
            await analysis.AnalyzeUrl("https://www.google.com", 443, logger);
            if (!analysis.IsReachable) {
                // Avoid false negatives when the endpoint is unreachable in CI.
                return;
            }
            Assert.False(analysis.IsSelfSigned);
#if NET8_0_OR_GREATER
            Assert.True(analysis.Chain.Count > 1);
#else
            // .NET Framework chain building can return only the leaf on some machines.
            Assert.NotEmpty(analysis.Chain);
#endif
        }

        [Fact]
        public async Task ExtractsRevocationEndpoints() {
            var logger = new InternalLogger();
            var analysis = new CertificateAnalysis { CtLogQueryOverride = _ => Task.FromResult("[]") };
            await analysis.AnalyzeUrl("https://www.google.com", 443, logger);
            Assert.NotNull(analysis.OcspUrls);
            Assert.NotNull(analysis.CrlUrls);
        }

        [Fact]
        public async Task ChecksCertificateTransparency() {
            var certPath = Path.Combine("Data", "wildcard.pem");
            var cert = CertificateLoaderCompat.LoadCertificateFromFile(certPath);
            var analysis = new CertificateAnalysis { CtLogQueryOverride = _ => Task.FromResult("[{\"id\":1}]") };
            await analysis.AnalyzeCertificateWithEnrichment(cert);
            Assert.True(analysis.PresentInCtLogs);
        }

        [Fact]
        public async Task CapturesCipherSuiteWhenEnabled() {
            var logger = new InternalLogger();
            var analysis = new CertificateAnalysis { CaptureTlsDetails = true };
            await analysis.AnalyzeUrl("https://www.google.com", 443, logger);
            if (!analysis.IsReachable) {
                return;
            }
            // Some platforms do not expose cipher suite details; accept empty.
            Assert.NotNull(analysis.CipherSuite);
        }

        [Fact]
        public async Task DetectsHostnameMismatch() {
            using var cert = CreateSelfSigned("example.com");
            var server = new TcpListenerFixture((l, t) => Task.Run(() => RunServer(l, cert, SslProtocols.Tls12, t), t));
            await server.InitializeAsync();

            try {
                var logger = new InternalLogger();
                var analysis = new CertificateAnalysis { CtLogQueryOverride = _ => Task.FromResult("[]") };
                await analysis.AnalyzeUrl($"https://localhost", server.Port, logger);
                Assert.NotNull(analysis.Certificate);
                Assert.False(analysis.HostnameMatch);
                Assert.False(analysis.IsValid);
            } finally {
                await server.DisposeAsync();
            }
        }

        [Fact]
        public async Task ErrorHttpStatusPreservesCertificateButKeepsReachabilityFalse() {
            using var cert = CreateSelfSigned("localhost");
            var server = new TcpListenerFixture((l, t) => Task.Run(() => RunServer(l, cert, SslProtocols.Tls12, t, "HTTP/1.1 500 Internal Server Error"), t));
            await server.InitializeAsync();

            try {
                var logger = new InternalLogger();
                var analysis = new CertificateAnalysis { CtLogQueryOverride = _ => Task.FromResult("[]") };
                await analysis.AnalyzeUrl("https://localhost", server.Port, logger);

                Assert.NotNull(analysis.Certificate);
                Assert.False(analysis.IsReachable);
                Assert.NotNull(analysis.ProtocolVersion);
            } finally {
                await server.DisposeAsync();
            }
        }

        [Fact]
        public async Task RedirectKeepsFirstObservedCertificate() {
            using var originCert = CreateSelfSigned("origin.invalid");
            using var redirectedCert = CreateSelfSigned("redirect.invalid");
            var redirectedServer = new TcpListenerFixture((l, t) => Task.Run(() => RunServer(l, redirectedCert, SslProtocols.Tls12, t), t));
            await redirectedServer.InitializeAsync();
            string redirectLocation = $"https://127.0.0.1:{redirectedServer.Port}/";
            var originServer = new TcpListenerFixture((l, t) => Task.Run(() => RunServer(
                l,
                originCert,
                SslProtocols.Tls12,
                t,
                "HTTP/1.1 302 Found",
                new[] { "Location: " + redirectLocation }), t));
            await originServer.InitializeAsync();

            try {
                var logger = new InternalLogger();
                var analysis = new CertificateAnalysis { CtLogQueryOverride = _ => Task.FromResult("[]") };
                await analysis.AnalyzeUrl("https://localhost", originServer.Port, logger);

                Assert.NotNull(analysis.Certificate);
                Assert.Contains("CN=origin.invalid", analysis.Certificate!.Subject, StringComparison.OrdinalIgnoreCase);
            } finally {
                await originServer.DisposeAsync();
                await redirectedServer.DisposeAsync();
            }
        }

#if NET8_0_OR_GREATER
        [Fact]
        public async Task DetectsTls13WhenSupported() {
            using var cert = CreateSelfSigned("localhost");
            var server = new TcpListenerFixture((l, t) => Task.Run(() => RunServer(l, cert, SslProtocols.Tls13, t), t));
            await server.InitializeAsync();

            try {
                var logger = new InternalLogger();
                var analysis = new CertificateAnalysis { CaptureTlsDetails = true, CtLogQueryOverride = _ => Task.FromResult("[]") };
                await analysis.AnalyzeUrl($"https://localhost", server.Port, logger);
                if (analysis.TlsProtocol != SslProtocols.Tls13) {
                    return;
                }
                Assert.True(analysis.Tls13Used);
            } finally {
                await server.DisposeAsync();
            }
        }
#endif

        [Fact]
        public void ExtractMxHostsSkipsInvalid() {
            List<DnsAnswer> records = new () {
                new DnsAnswer { DataRaw = "10 mx1.example.com", Type = DnsRecordType.MX },
                new DnsAnswer { DataRaw = "20 ", Type = DnsRecordType.MX },
                new DnsAnswer { DataRaw = "30", Type = DnsRecordType.MX }
            };

            List<string> hosts = CertificateAnalysis.ExtractMxHosts(records).ToList();

            Assert.Single(hosts);
            Assert.Equal("mx1.example.com", hosts[0]);
        }

        private static async Task RunServer(
            TcpListener listener,
            X509Certificate2 cert,
            SslProtocols protocol,
            CancellationToken token,
            string statusLine = "HTTP/1.1 200 OK",
            IReadOnlyList<string>? headers = null) {
            try {
                while (!token.IsCancellationRequested) {
                    var clientTask = listener.AcceptTcpClientAsync();
                    var completed = await Task.WhenAny(clientTask, Task.Delay(Timeout.Infinite, token));
                    if (completed != clientTask) {
                        try { await clientTask; } catch { }
                        break;
                    }

                    var client = await clientTask;
                    _ = Task.Run(async () => {
                        using var tcp = client;
                        using var ssl = new SslStream(tcp.GetStream());
                        await ssl.AuthenticateAsServerAsync(cert, false, protocol, false);
                        using var reader = new StreamReader(ssl);
                        using var writer = new StreamWriter(ssl) { AutoFlush = true, NewLine = "\r\n" };
                        await reader.ReadLineAsync();
                          string? line;
                          do {
                              line = await reader.ReadLineAsync();
                          } while (!string.IsNullOrEmpty(line));
                        await writer.WriteLineAsync(statusLine);
                        if (headers != null) {
                            foreach (string header in headers) {
                                await writer.WriteLineAsync(header);
                            }
                        }
                        await writer.WriteLineAsync("Content-Length: 0");
                        await writer.WriteLineAsync();
                    }, token);
                }
            } catch {
                // ignore on shutdown
            }
        }

        private static async Task RunTlsOnlyServer(
            TcpListener listener,
            X509Certificate2 cert,
            SslProtocols protocol,
            CancellationToken token) {
            try {
                while (!token.IsCancellationRequested) {
                    var clientTask = listener.AcceptTcpClientAsync();
                    var completed = await Task.WhenAny(clientTask, Task.Delay(Timeout.Infinite, token));
                    if (completed != clientTask) {
                        try { await clientTask; } catch { }
                        break;
                    }

                    var client = await clientTask;
                    _ = Task.Run(async () => {
                        try {
                            using var tcp = client;
                            using var ssl = new SslStream(tcp.GetStream());
                            await ssl.AuthenticateAsServerAsync(cert, false, protocol, false);
                        } catch (Exception ex) {
                            if (!token.IsCancellationRequested) {
                                Trace.TraceError("TLS test server failed: " + ex);
                            }
                        }
                    }, token);
                }
            } catch (Exception ex) when (token.IsCancellationRequested || ex is ObjectDisposedException) {
                // ignore on shutdown
            }
        }

        private static async Task RunTcpCloseServer(TcpListener listener, CancellationToken token) {
            try {
                // Single accept: the failure-evidence tests expect exactly one probe attempt.
                var clientTask = listener.AcceptTcpClientAsync();
                var completed = await Task.WhenAny(clientTask, Task.Delay(Timeout.Infinite, token));
                if (completed != clientTask) {
                    try { await clientTask; } catch { }
                    return;
                }

                using var client = await clientTask;
            } catch (Exception ex) when (token.IsCancellationRequested || ex is ObjectDisposedException) {
                // ignore on shutdown
            }
        }

        private static X509Certificate2 CreateSelfSigned(string cn) {
            using var rsa = RSA.Create(2048);
            var req = new CertificateRequest($"CN={cn}", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
            var cert = req.CreateSelfSigned(DateTimeOffset.Now.AddDays(-1), DateTimeOffset.Now.AddDays(30));
            return CertificateLoaderCompat.LoadPkcs12(cert.Export(X509ContentType.Pfx));
        }

#if NET472
        private static async Task RunFrameworkPairedCertificateServer(
            TcpListener listener,
            X509Certificate2 peerOnlyCertificate,
            X509Certificate2 httpCertificate,
            CancellationToken token) {
            int connectionCount = 0;
            try {
                while (!token.IsCancellationRequested) {
                    var clientTask = listener.AcceptTcpClientAsync();
                    var completed = await Task.WhenAny(clientTask, Task.Delay(Timeout.Infinite, token));
                    if (completed != clientTask) {
                        try { await clientTask; } catch { }
                        break;
                    }

                    var client = await clientTask;
                    int connectionNumber = Interlocked.Increment(ref connectionCount);
                    _ = Task.Run(async () => {
                        using var tcp = client;
                        using var ssl = new SslStream(tcp.GetStream());
                        X509Certificate2 certificate = connectionNumber == 1
                            ? peerOnlyCertificate
                            : httpCertificate;
                        await ssl.AuthenticateAsServerAsync(certificate, false, SslProtocols.Tls12, false);
                        if (connectionNumber == 1) {
                            return;
                        }

                        using var reader = new StreamReader(ssl);
                        using var writer = new StreamWriter(ssl) { AutoFlush = true, NewLine = "\r\n" };
                        await reader.ReadLineAsync();
                        string? line;
                        do {
                            line = await reader.ReadLineAsync();
                        } while (!string.IsNullOrEmpty(line));
                        await writer.WriteLineAsync("HTTP/1.1 200 OK");
                        await writer.WriteLineAsync("Content-Length: 0");
                        await writer.WriteLineAsync();
                    }, token);
                }
            } catch (Exception ex) when (token.IsCancellationRequested || ex is ObjectDisposedException) {
                // ignore on shutdown
            }
        }
#endif

        private sealed class RedirectSequenceHandler : HttpMessageHandler {
            public List<string> RequestHosts { get; } = new();

            protected override Task<HttpResponseMessage> SendAsync(
                HttpRequestMessage request,
                CancellationToken cancellationToken) {
                string host = request.RequestUri?.Host ?? string.Empty;
                RequestHosts.Add(host);
                HttpResponseMessage response;
                if (RequestHosts.Count == 1) {
                    response = new HttpResponseMessage(HttpStatusCode.Found);
                    response.Headers.Location = new Uri("https://edge.azurefd.net/hop");
                } else if (RequestHosts.Count == 2) {
                    response = new HttpResponseMessage(HttpStatusCode.TemporaryRedirect);
                    response.Headers.Location = new Uri("https://origin.example/return");
                } else if (RequestHosts.Count == 3) {
                    response = new HttpResponseMessage(HttpStatusCode.Found);
                    response.Headers.Location = new Uri("https://edge.azurefd.net/again");
                } else if (RequestHosts.Count == 4) {
                    response = new HttpResponseMessage(HttpStatusCode.TemporaryRedirect);
                    response.Headers.Location = new Uri("https://final.example/done");
                } else {
                    response = new HttpResponseMessage(HttpStatusCode.OK);
                }
                response.RequestMessage = request;
                return Task.FromResult(response);
            }
        }

        private sealed class MultipleChoicesRedirectHandler : HttpMessageHandler {
            public List<string> RequestHosts { get; } = new();

            protected override Task<HttpResponseMessage> SendAsync(
                HttpRequestMessage request,
                CancellationToken cancellationToken) {
                RequestHosts.Add(request.RequestUri?.Host ?? string.Empty);
                var response = new HttpResponseMessage(
                    RequestHosts.Count == 1 ? HttpStatusCode.MultipleChoices : HttpStatusCode.OK) {
                    RequestMessage = request
                };
                if (RequestHosts.Count == 1) {
                    response.Headers.Location = new Uri("https://selected.example/destination");
                }
                return Task.FromResult(response);
            }
        }

        private sealed class HttpsDowngradeRedirectHandler : HttpMessageHandler {
            public List<string> RequestUris { get; } = new();

            protected override Task<HttpResponseMessage> SendAsync(
                HttpRequestMessage request,
                CancellationToken cancellationToken) {
                RequestUris.Add(request.RequestUri?.AbsoluteUri ?? string.Empty);
                var response = new HttpResponseMessage(HttpStatusCode.Found) {
                    RequestMessage = request
                };
                response.Headers.Location = new Uri("http://plain.example/destination");
                return Task.FromResult(response);
            }
        }

        private sealed class SlowRedirectSequenceHandler : HttpMessageHandler {
            public int RequestCount { get; private set; }

            protected override async Task<HttpResponseMessage> SendAsync(
                HttpRequestMessage request,
                CancellationToken cancellationToken) {
                RequestCount++;
                await Task.Delay(1650, cancellationToken);
                var response = new HttpResponseMessage(HttpStatusCode.Found) {
                    RequestMessage = request
                };
                response.Headers.Location = new Uri($"https://hop{RequestCount}.example/next");
                return response;
            }
        }

        private sealed class RedirectWithUnbufferableContentHandler : HttpMessageHandler {
            public int RequestCount { get; private set; }

            protected override Task<HttpResponseMessage> SendAsync(
                HttpRequestMessage request,
                CancellationToken cancellationToken) {
                RequestCount++;
                var response = new HttpResponseMessage(
                    RequestCount == 1 ? HttpStatusCode.Found : HttpStatusCode.OK) {
                    RequestMessage = request
                };
                if (RequestCount == 1) {
                    response.Headers.Location = new Uri("https://final.example/done");
                    response.Content = new UnbufferableContent();
                }
                return Task.FromResult(response);
            }
        }

        private sealed class RemoteAddressRedirectHandler : HttpMessageHandler {
            private readonly CertificateAnalysis _analysis;

            public RemoteAddressRedirectHandler(CertificateAnalysis analysis) {
                _analysis = analysis;
            }

            public int RequestCount { get; private set; }

            protected override Task<HttpResponseMessage> SendAsync(
                HttpRequestMessage request,
                CancellationToken cancellationToken) {
                RequestCount++;
                var setter = typeof(CertificateAnalysis)
                    .GetProperty(nameof(CertificateAnalysis.RemoteAddress))!
                    .GetSetMethod(nonPublic: true)!;
                setter.Invoke(_analysis, new object[] {
                    RequestCount == 1 ? IPAddress.Loopback : IPAddress.IPv6Loopback
                });

                var response = new HttpResponseMessage(
                    RequestCount == 1 ? HttpStatusCode.Found : HttpStatusCode.OK) {
                    RequestMessage = request
                };
                if (RequestCount == 1) {
                    response.Headers.Location = new Uri("https://final.example/done");
                }
                return Task.FromResult(response);
            }
        }

        private sealed class UnbufferableContent : HttpContent {
            protected override Task SerializeToStreamAsync(Stream stream, TransportContext? context) {
                return Task.FromException(new InvalidOperationException("Redirect content must not be buffered."));
            }

            protected override bool TryComputeLength(out long length) {
                length = 0;
                return false;
            }
        }

        private sealed class CountingTcpClient : TcpClient {
            public int DisposeCount { get; private set; }

            protected override void Dispose(bool disposing) {
                if (disposing) {
                    DisposeCount++;
                }
                base.Dispose(disposing);
            }
        }
    }
}
