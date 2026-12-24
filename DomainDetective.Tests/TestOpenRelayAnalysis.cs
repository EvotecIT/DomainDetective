namespace DomainDetective.Tests {
    public class TestOpenRelayAnalysis {
        [Fact]
        public async Task OpenRelayServerReturnsTrue() {
            var listener = new System.Net.Sockets.TcpListener(System.Net.IPAddress.Loopback, 0);
            listener.Start();
            var port = ((System.Net.IPEndPoint)listener.LocalEndpoint).Port;
            var serverTask = System.Threading.Tasks.Task.Run(async () => {
                using var client = await listener.AcceptTcpClientAsync();
                using var stream = client.GetStream();
                using var reader = new System.IO.StreamReader(stream);
                using var writer = new System.IO.StreamWriter(stream) { AutoFlush = true, NewLine = "\r\n" };
                await writer.WriteLineAsync("220-test");
                await writer.WriteLineAsync("220 local ESMTP");
                await reader.ReadLineAsync();
                await writer.WriteLineAsync("250-hello");
                await writer.WriteLineAsync("250 hello");
                await reader.ReadLineAsync();
                await writer.WriteLineAsync("250-OK");
                await writer.WriteLineAsync("250 OK");
                await reader.ReadLineAsync();
                await writer.WriteLineAsync("250-OK");
                await writer.WriteLineAsync("250 OK");
                await reader.ReadLineAsync();
                await writer.WriteLineAsync("221 bye");
            });

            try {
                var analysis = new OpenRelayAnalysis();
                await analysis.AnalyzeServer("localhost", port, new InternalLogger());
                Assert.Equal(OpenRelayStatus.AllowsRelay, analysis.ServerResults[$"localhost:{port}"].Status); 
            } finally {
                listener.Stop();
                await serverTask;
            }
        }

        [Fact]
        public async Task RelayDeniedReturnsFalse() {
            var listener = new System.Net.Sockets.TcpListener(System.Net.IPAddress.Loopback, 0);
            listener.Start();
            var port = ((System.Net.IPEndPoint)listener.LocalEndpoint).Port;
            var serverTask = System.Threading.Tasks.Task.Run(async () => {
                using var client = await listener.AcceptTcpClientAsync();
                using var stream = client.GetStream();
                using var reader = new System.IO.StreamReader(stream);
                using var writer = new System.IO.StreamWriter(stream) { AutoFlush = true, NewLine = "\r\n" };
                await writer.WriteLineAsync("220-test");
                await writer.WriteLineAsync("220 local ESMTP");
                await reader.ReadLineAsync();
                await writer.WriteLineAsync("250-hello");
                await writer.WriteLineAsync("250 hello");
                await reader.ReadLineAsync();
                await writer.WriteLineAsync("250-OK");
                await writer.WriteLineAsync("250 OK");
                await reader.ReadLineAsync();
                await writer.WriteLineAsync("550 relay denied");
                await reader.ReadLineAsync();
                await writer.WriteLineAsync("221 bye");
            });

            try {
                var analysis = new OpenRelayAnalysis();
                await analysis.AnalyzeServer("localhost", port, new InternalLogger());
                Assert.Equal(OpenRelayStatus.Denied, analysis.ServerResults[$"localhost:{port}"].Status);
            } finally {
                listener.Stop();
                await serverTask;
            }
        }

        [Fact]
        public async Task RelayUserNotLocalReturnsFalse() {
            var listener = new System.Net.Sockets.TcpListener(System.Net.IPAddress.Loopback, 0);
            listener.Start();
            var port = ((System.Net.IPEndPoint)listener.LocalEndpoint).Port;
            var serverTask = System.Threading.Tasks.Task.Run(async () => {
                using var client = await listener.AcceptTcpClientAsync();
                using var stream = client.GetStream();
                using var reader = new System.IO.StreamReader(stream);
                using var writer = new System.IO.StreamWriter(stream) { AutoFlush = true, NewLine = "\r\n" };
                await writer.WriteLineAsync("220-test");
                await writer.WriteLineAsync("220 local ESMTP");
                await reader.ReadLineAsync();
                await writer.WriteLineAsync("250-hello");
                await writer.WriteLineAsync("250 hello");
                await reader.ReadLineAsync();
                await writer.WriteLineAsync("250-OK");
                await writer.WriteLineAsync("250 OK");
                await reader.ReadLineAsync();
                await writer.WriteLineAsync("551 user not local");
                await reader.ReadLineAsync();
                await writer.WriteLineAsync("221 bye");
            });

            try {
                var analysis = new OpenRelayAnalysis();
                await analysis.AnalyzeServer("localhost", port, new InternalLogger());
                Assert.Equal(OpenRelayStatus.Denied, analysis.ServerResults[$"localhost:{port}"].Status);
            } finally {
                listener.Stop();
                await serverTask;
            }
        }

        [Fact]
        public async Task ResultsDoNotAccumulateAcrossCalls() {
            var listener1 = new System.Net.Sockets.TcpListener(System.Net.IPAddress.Loopback, 0);
            listener1.Start();
            var port1 = ((System.Net.IPEndPoint)listener1.LocalEndpoint).Port;
            var serverTask1 = System.Threading.Tasks.Task.Run(async () => {
                using var client = await listener1.AcceptTcpClientAsync();
                using var stream = client.GetStream();
                using var reader = new System.IO.StreamReader(stream);
                using var writer = new System.IO.StreamWriter(stream) { AutoFlush = true, NewLine = "\r\n" };
                await writer.WriteLineAsync("220-test");
                await writer.WriteLineAsync("220 local ESMTP");
                await reader.ReadLineAsync();
                await writer.WriteLineAsync("250-hello");
                await writer.WriteLineAsync("250 hello");
                await reader.ReadLineAsync();
                await writer.WriteLineAsync("250-OK");
                await writer.WriteLineAsync("250 OK");
                await reader.ReadLineAsync();
                await writer.WriteLineAsync("250-OK");
                await writer.WriteLineAsync("250 OK");
                await reader.ReadLineAsync();
                await writer.WriteLineAsync("221 bye");
            });

            var analysis = new OpenRelayAnalysis();
            try {
                await analysis.AnalyzeServer("localhost", port1, new InternalLogger());
                Assert.Single(analysis.ServerResults);
                Assert.True(analysis.ServerResults.ContainsKey($"localhost:{port1}"));
            } finally {
                listener1.Stop();
                await serverTask1;
            }

            var listener2 = new System.Net.Sockets.TcpListener(System.Net.IPAddress.Loopback, 0);
            listener2.Start();
            var port2 = ((System.Net.IPEndPoint)listener2.LocalEndpoint).Port;
            var serverTask2 = System.Threading.Tasks.Task.Run(async () => {
                using var client = await listener2.AcceptTcpClientAsync();
                using var stream = client.GetStream();
                using var reader = new System.IO.StreamReader(stream);
                using var writer = new System.IO.StreamWriter(stream) { AutoFlush = true, NewLine = "\r\n" };
                await writer.WriteLineAsync("220-test");
                await writer.WriteLineAsync("220 local ESMTP");
                await reader.ReadLineAsync();
                await writer.WriteLineAsync("250-hello");
                await writer.WriteLineAsync("250 hello");
                await reader.ReadLineAsync();
                await writer.WriteLineAsync("250-OK");
                await writer.WriteLineAsync("250 OK");
                await reader.ReadLineAsync();
                await writer.WriteLineAsync("550 relay denied");
                await reader.ReadLineAsync();
                await writer.WriteLineAsync("221 bye");
            });

            try {
                await analysis.AnalyzeServer("localhost", port2, new InternalLogger());
                Assert.Single(analysis.ServerResults);
                Assert.False(analysis.ServerResults.ContainsKey($"localhost:{port1}"));
                Assert.Equal(OpenRelayStatus.Denied, analysis.ServerResults[$"localhost:{port2}"].Status); 
            } finally {
                listener2.Stop();
                await serverTask2;
            }
        }

        [Fact]
        public async Task AnalyzeServersClearsPreviousResults() {
            var listener1 = new System.Net.Sockets.TcpListener(System.Net.IPAddress.Loopback, 0);
            listener1.Start();
            var port1 = ((System.Net.IPEndPoint)listener1.LocalEndpoint).Port;
            var serverTask1 = System.Threading.Tasks.Task.Run(async () => {
                using var client = await listener1.AcceptTcpClientAsync();
                using var stream = client.GetStream();
                using var reader = new System.IO.StreamReader(stream);
                using var writer = new System.IO.StreamWriter(stream) { AutoFlush = true, NewLine = "\r\n" };
                await writer.WriteLineAsync("220-test");
                await writer.WriteLineAsync("220 local ESMTP");
                await reader.ReadLineAsync();
                await writer.WriteLineAsync("250-hello");
                await writer.WriteLineAsync("250 hello");
                await reader.ReadLineAsync();
                await writer.WriteLineAsync("250-OK");
                await writer.WriteLineAsync("250 OK");
                await reader.ReadLineAsync();
                await writer.WriteLineAsync("250-OK");
                await writer.WriteLineAsync("250 OK");
                await reader.ReadLineAsync();
                await writer.WriteLineAsync("221 bye");
            });

            var analysis = new OpenRelayAnalysis();
            try {
                await analysis.AnalyzeServer("localhost", port1, new InternalLogger());
                Assert.Single(analysis.ServerResults);
            } finally {
                listener1.Stop();
                await serverTask1;
            }

            var listener2 = new System.Net.Sockets.TcpListener(System.Net.IPAddress.Loopback, 0);
            listener2.Start();
            var port2 = ((System.Net.IPEndPoint)listener2.LocalEndpoint).Port;
            var serverTask2 = System.Threading.Tasks.Task.Run(async () => {
                using var client = await listener2.AcceptTcpClientAsync();
                using var stream = client.GetStream();
                using var reader = new System.IO.StreamReader(stream);
                using var writer = new System.IO.StreamWriter(stream) { AutoFlush = true, NewLine = "\r\n" };
                await writer.WriteLineAsync("220-test");
                await writer.WriteLineAsync("220 local ESMTP");
                await reader.ReadLineAsync();
                await writer.WriteLineAsync("250-hello");
                await writer.WriteLineAsync("250 hello");
                await reader.ReadLineAsync();
                await writer.WriteLineAsync("250-OK");
                await writer.WriteLineAsync("250 OK");
                await reader.ReadLineAsync();
                await writer.WriteLineAsync("550 relay denied");
                await reader.ReadLineAsync();
                await writer.WriteLineAsync("221 bye");
            });

            try {
                await analysis.AnalyzeServers(new[] { "localhost" }, new[] { port2 }, new InternalLogger());
                Assert.Single(analysis.ServerResults);
                Assert.False(analysis.ServerResults.ContainsKey($"localhost:{port1}"));
                Assert.Equal(OpenRelayStatus.Denied, analysis.ServerResults[$"localhost:{port2}"].Status);
            } finally {
                listener2.Stop();
                await serverTask2;
            }
        }

        [Fact]
        public async Task AnalyzeServersMultiplePorts() {
            var listener1 = new System.Net.Sockets.TcpListener(System.Net.IPAddress.Loopback, 0);
            listener1.Start();
            var port1 = ((System.Net.IPEndPoint)listener1.LocalEndpoint).Port;
            var serverTask1 = System.Threading.Tasks.Task.Run(async () => {
                using var client = await listener1.AcceptTcpClientAsync();
                using var stream = client.GetStream();
                using var reader = new System.IO.StreamReader(stream);
                using var writer = new System.IO.StreamWriter(stream) { AutoFlush = true, NewLine = "\r\n" };
                await writer.WriteLineAsync("220-test");
                await writer.WriteLineAsync("220 local ESMTP");
                await reader.ReadLineAsync();
                await writer.WriteLineAsync("250-hello");
                await writer.WriteLineAsync("250 hello");
                await reader.ReadLineAsync();
                await writer.WriteLineAsync("250-OK");
                await writer.WriteLineAsync("250 OK");
                await reader.ReadLineAsync();
                await writer.WriteLineAsync("250-OK");
                await writer.WriteLineAsync("250 OK");
                await reader.ReadLineAsync();
                await writer.WriteLineAsync("221 bye");
            });

            var listener2 = new System.Net.Sockets.TcpListener(System.Net.IPAddress.Loopback, 0);
            listener2.Start();
            var port2 = ((System.Net.IPEndPoint)listener2.LocalEndpoint).Port;
            var serverTask2 = System.Threading.Tasks.Task.Run(async () => {
                using var client = await listener2.AcceptTcpClientAsync();
                using var stream = client.GetStream();
                using var reader = new System.IO.StreamReader(stream);
                using var writer = new System.IO.StreamWriter(stream) { AutoFlush = true, NewLine = "\r\n" };
                await writer.WriteLineAsync("220-test");
                await writer.WriteLineAsync("220 local ESMTP");
                await reader.ReadLineAsync();
                await writer.WriteLineAsync("250-hello");
                await writer.WriteLineAsync("250 hello");
                await reader.ReadLineAsync();
                await writer.WriteLineAsync("250-OK");
                await writer.WriteLineAsync("250 OK");
                await reader.ReadLineAsync();
                await writer.WriteLineAsync("550 relay denied");
                await reader.ReadLineAsync();
                await writer.WriteLineAsync("221 bye");
            });

            try {
                var analysis = new OpenRelayAnalysis();
                await analysis.AnalyzeServers(new[] { "localhost" }, new[] { port1, port2 }, new InternalLogger());
                Assert.Equal(2, analysis.ServerResults.Count);
                Assert.Equal(OpenRelayStatus.AllowsRelay, analysis.ServerResults[$"localhost:{port1}"].Status);
                Assert.Equal(OpenRelayStatus.Denied, analysis.ServerResults[$"localhost:{port2}"].Status);
            } finally {
                listener1.Stop();
                listener2.Stop();
                await serverTask1;
                await serverTask2;
            }
        }

        [Fact]
        public async Task CancelsDuringAnalysis() {
            var listener = new System.Net.Sockets.TcpListener(System.Net.IPAddress.Loopback, 0);
            listener.Start();
            var port = ((System.Net.IPEndPoint)listener.LocalEndpoint).Port;
            using var cts = new System.Threading.CancellationTokenSource();
            var serverTask = System.Threading.Tasks.Task.Run(async () => {
                using var client = await listener.AcceptTcpClientAsync();
                using var stream = client.GetStream();
                using var reader = new System.IO.StreamReader(stream);
                using var writer = new System.IO.StreamWriter(stream) { AutoFlush = true, NewLine = "\r\n" };
                await writer.WriteLineAsync("220-test");
                await writer.WriteLineAsync("220 local ESMTP");
                await reader.ReadLineAsync();
                await System.Threading.Tasks.Task.Delay(System.Threading.Timeout.Infinite, cts.Token).ContinueWith(_ => { });
            }, cts.Token);

            var analysis = new OpenRelayAnalysis();
            var analyzeTask = analysis.AnalyzeServer("localhost", port, new InternalLogger(), cts.Token);
            cts.Cancel();

            await Assert.ThrowsAsync<System.OperationCanceledException>(() => analyzeTask);

            listener.Stop();
            try { await serverTask; } catch (System.Exception) { }
        }

        [Fact]
        public async Task ConnectionFailureReturnsConnectionFailed() {
            var listener = new System.Net.Sockets.TcpListener(System.Net.IPAddress.Loopback, 0);
            listener.Start();
            var port = ((System.Net.IPEndPoint)listener.LocalEndpoint).Port;
            listener.Stop();

            var analysis = new OpenRelayAnalysis();
            await analysis.AnalyzeServer("localhost", port, new InternalLogger());

            var result = analysis.ServerResults[$"localhost:{port}"];
            Assert.Equal(OpenRelayStatus.ConnectionFailed, result.Status);
            Assert.NotNull(result.SocketErrorCode);
        }

        [Fact]
        public async Task MultiLineRcptResponseBeforeDataIsHandled() {
            var listener = new System.Net.Sockets.TcpListener(System.Net.IPAddress.Loopback, 0);
            listener.Start();
            var port = ((System.Net.IPEndPoint)listener.LocalEndpoint).Port;
            var serverTask = System.Threading.Tasks.Task.Run(async () => {
                using var client = await listener.AcceptTcpClientAsync();
                using var stream = client.GetStream();
                using var reader = new System.IO.StreamReader(stream);
                using var writer = new System.IO.StreamWriter(stream) { AutoFlush = true, NewLine = "\r\n" };
                await writer.WriteLineAsync("220-test");
                await writer.WriteLineAsync("220 local ESMTP");
                await reader.ReadLineAsync();
                await writer.WriteLineAsync("250-hello");
                await writer.WriteLineAsync("250 hello");
                await reader.ReadLineAsync();
                await writer.WriteLineAsync("250-OK");
                await writer.WriteLineAsync("250 OK");
                await reader.ReadLineAsync();
                await writer.WriteLineAsync("250-OK");
                await writer.WriteLineAsync("250 2.1.5 Ok");
                await writer.WriteLineAsync("354 send data");
                var cmd = await reader.ReadLineAsync();
                if (cmd?.StartsWith("QUIT", System.StringComparison.OrdinalIgnoreCase) == true) {
                    await writer.WriteLineAsync("221 bye");
                }
            });

            try {
                var analysis = new OpenRelayAnalysis();
                await analysis.AnalyzeServer("localhost", port, new InternalLogger());
                Assert.Equal(OpenRelayStatus.AllowsRelay, analysis.ServerResults[$"localhost:{port}"].Status); 
            } finally {
                listener.Stop();
                await serverTask;
            }
        }

        [Fact]
        public async Task DomainCheckReportsOpenRelayOnEarlierMailHost() {
            var listener = new System.Net.Sockets.TcpListener(System.Net.IPAddress.Loopback, 0);
            listener.Start();
            var port = ((System.Net.IPEndPoint)listener.LocalEndpoint).Port;
            // Both names reach the same listener: "localhost" relays and "127.0.0.1" refuses.
            var serverTask = System.Threading.Tasks.Task.Run(async () => {
                while (true) {
                    System.Net.Sockets.TcpClient client;
                    try {
                        client = await listener.AcceptTcpClientAsync();
                    } catch (System.Exception ex) when (ex is System.Net.Sockets.SocketException or System.ObjectDisposedException or System.InvalidOperationException) {
                        return;
                    }
                    using (client) {
                        using var stream = client.GetStream();
                        using var reader = new System.IO.StreamReader(stream);
                        using var writer = new System.IO.StreamWriter(stream) { AutoFlush = true, NewLine = "\r\n" };
                        await writer.WriteLineAsync("220 test");
                        var helo = await reader.ReadLineAsync();
                        await writer.WriteLineAsync("250 hello");
                        await reader.ReadLineAsync();
                        await writer.WriteLineAsync("250 ok");
                        await reader.ReadLineAsync();
                        await writer.WriteLineAsync(helo == "HELO localhost" ? "250 ok" : "550 relay denied");
                        await reader.ReadLineAsync();
                        await writer.WriteLineAsync("221 bye");
                    }
                }
            });

            try {
                var health = new DomainHealthCheck();
                health.DnsConfiguration.QueryDnsResponseOverride = (name, type, _) => Task.FromResult(new DnsClientX.DnsResponse {
                    Status = DnsClientX.DnsResponseCode.NoError,
                    Answers = type == DnsClientX.DnsRecordType.MX
                        ? new[] { "10 localhost", "20 127.0.0.1" }.Select(data => new DnsClientX.DnsAnswer { Name = name, Type = type, DataRaw = data }).ToArray()
                        : System.Array.Empty<DnsClientX.DnsAnswer>()
                });

                await health.VerifyOpenRelay("example.com", port);

                var analysis = health.OpenRelayAnalysis;
                Assert.Equal(2, analysis.ServerResults.Count);
                Assert.Equal(OpenRelayStatus.AllowsRelay, analysis.ServerResults[$"localhost:{port}"].Status);
                Assert.Equal(OpenRelayStatus.Denied, analysis.ServerResults[$"127.0.0.1:{port}"].Status);
                Assert.Single(analysis.Assessments, item => item.Code == OpenRelayCodes.AllowsRelay && item.Target == $"localhost:{port}");
                Assert.Single(analysis.Assessments, item => item.Code == OpenRelayCodes.Denied && item.Target == $"127.0.0.1:{port}");
                Assert.Equal("allows 1/2", DomainDetective.Views.Converters.Convert(analysis).Summary);
            } finally {
                listener.Stop();
                await serverTask;
            }
        }

        [Fact]
        public async Task RepeatedDomainChecksDropResultsOfTheEarlierDomain() {
            var health = new DomainHealthCheck();
            health.DnsConfiguration.QueryDnsResponseOverride = (_, _, _) => throw new System.InvalidOperationException("DNS is not available");
            health.OpenRelayAnalysis.ServerResults["mx.example.com:25"] = new OpenRelayAnalysis.OpenRelayResult { Status = OpenRelayStatus.AllowsRelay };
            health.OpenResolverAnalysis.ServerResults["ns.example.com:53"] = true;
            health.OpenResolverAnalysis.ServerDetails["ns.example.com:53"] = new OpenResolverResult { Status = OpenResolverStatus.Open };
            health.SmtpBannerAnalysis.ServerResults["mx.example.com:25"] = new SMTPBannerAnalysis.BannerResult();
            health.SmtpAuthAnalysis.ServerMechanisms["mx.example.com:25"] = new[] { "PLAIN" };
            health.SmtpAuthAnalysis.ServerCapabilities["mx.example.com:25"] = new[] { "AUTH PLAIN" };
            health.MailLatencyAnalysis.ServerResults["mx.example.com:25"] = new MailLatencyAnalysis.LatencyResult();

            var relayView = DomainDetective.Views.Converters.Convert(health.OpenRelayAnalysis);
            var latencyView = DomainDetective.Views.Converters.Convert(health.MailLatencyAnalysis);
            var resolverView = DomainDetective.Views.Converters.Convert(health.OpenResolverAnalysis);

            // A public suffix ends the first two checks early, and the failed MX lookup ends the others.
            await health.VerifyOpenRelay("co.uk");
            await health.VerifyOpenResolver("co.uk");
            await Record.ExceptionAsync(() => health.VerifySMTPBanner("example.org"));
            await Record.ExceptionAsync(() => health.VerifySmtpAuth("example.org"));
            await Record.ExceptionAsync(() => health.VerifyMailLatency("example.org"));

            Assert.Single(relayView.Results);
            Assert.Single(resolverView.Details);
            Assert.Empty(health.OpenRelayAnalysis.ServerResults);
            Assert.Empty(health.OpenResolverAnalysis.ServerResults);
            Assert.Empty(health.OpenResolverAnalysis.ServerDetails);
            Assert.Equal("co.uk", health.OpenResolverAnalysis.Subject);
            Assert.Empty(health.SmtpBannerAnalysis.ServerResults);
            Assert.Empty(health.SmtpAuthAnalysis.ServerMechanisms);
            Assert.Empty(health.SmtpAuthAnalysis.ServerCapabilities);
            Assert.Empty(health.MailLatencyAnalysis.ServerResults);
            Assert.Single(latencyView.Servers);
        }

        private class CountingTcpClient : System.Net.Sockets.TcpClient {
            public static int DisposeCount { get; set; }
            protected override void Dispose(bool disposing) {
                if (disposing) {
                    DisposeCount++;
                }
                base.Dispose(disposing);
            }
        }

        [Fact]
        public async Task TcpClientIsDisposedAfterAnalysis() {
            CountingTcpClient.DisposeCount = 0;
            var original = OpenRelayAnalysis.CreateClient;
            // Other tests check open relay at the same time through the same factory. Only connections made from here count.
            var here = new System.Threading.AsyncLocal<bool> { Value = true };
            OpenRelayAnalysis.CreateClient = () => here.Value ? new CountingTcpClient() : original();

            var listener = new System.Net.Sockets.TcpListener(System.Net.IPAddress.Loopback, 0);
            listener.Start();
            var port = ((System.Net.IPEndPoint)listener.LocalEndpoint).Port;
            var serverTask = System.Threading.Tasks.Task.Run(async () => {
                using var client = await listener.AcceptTcpClientAsync();
                using var stream = client.GetStream();
                using var reader = new System.IO.StreamReader(stream);
                using var writer = new System.IO.StreamWriter(stream) { AutoFlush = true, NewLine = "\r\n" };
                await writer.WriteLineAsync("220 ready");
                await reader.ReadLineAsync();
                await writer.WriteLineAsync("221 bye");
            });

            try {
                var analysis = new OpenRelayAnalysis();
                await analysis.AnalyzeServer("localhost", port, new InternalLogger());
            } finally {
                OpenRelayAnalysis.CreateClient = original;
                listener.Stop();
                await serverTask;
            }

            Assert.Equal(1, CountingTcpClient.DisposeCount);
        }
    }
}