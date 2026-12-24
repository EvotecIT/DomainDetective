using System;
using System.Net;
using System.Net.Http;
using System.Text;
using System.Threading.Tasks;
using Xunit.Sdk;

namespace DomainDetective.Tests {
    [Collection("HttpListener")]
    public class TestSecurityTXTAnalysis {
        [Fact]
        public async Task ValidSecurityTxtIsParsed() {
            using var listener = StartListener(out var prefix);
            var expires = DateTime.UtcNow.AddDays(30).ToString("yyyy-MM-ddTHH:mm:ssZ");
            var content = $"Contact: mailto:admin@example.com\nExpires: {expires}";
            var serverTask = Task.Run(async () => {
                try {
                    var ctx = await listener.GetContextAsync();
                    ctx.Response.StatusCode = 200;
                    ctx.Response.ContentType = "text/plain";
                    var buffer = Encoding.UTF8.GetBytes(content);
                    await ctx.Response.OutputStream.WriteAsync(buffer, 0, buffer.Length);
                    ctx.Response.Close();
                } catch (ObjectDisposedException) {
                    // listener stopped before context was retrieved
                } catch (HttpListenerException) {
                    // listener stopped before context was retrieved
                }
            });

            try {
                var healthCheck = new DomainHealthCheck();
                await healthCheck.Verify(prefix.Replace("http://", string.Empty).TrimEnd('/'), new[] { HealthCheckType.SECURITYTXT });
                Assert.True(healthCheck.SecurityTXTAnalysis.RecordPresent);
                Assert.True(healthCheck.SecurityTXTAnalysis.RecordValid);
                Assert.True(healthCheck.SecurityTXTAnalysis.FallbackUsed);
                Assert.Contains("admin@example.com", healthCheck.SecurityTXTAnalysis.ContactEmail);
            } finally {
                listener.Stop();
                await serverTask;
            }
        }

        [Fact]
        public async Task MissingContactMakesRecordInvalid() {
            using var listener = StartListener(out var prefix);
            var expires = DateTime.UtcNow.AddDays(30).ToString("yyyy-MM-ddTHH:mm:ssZ");
            var content = $"Expires: {expires}";
            var serverTask = Task.Run(async () => {
                try {
                    var ctx = await listener.GetContextAsync();
                    ctx.Response.StatusCode = 200;
                    ctx.Response.ContentType = "text/plain";
                    var buffer = Encoding.UTF8.GetBytes(content);
                    await ctx.Response.OutputStream.WriteAsync(buffer, 0, buffer.Length);
                    ctx.Response.Close();
                } catch (ObjectDisposedException) {
                    // listener stopped before context was retrieved
                } catch (HttpListenerException) {
                    // listener stopped before context was retrieved
                }
            });

            try {
                var healthCheck = new DomainHealthCheck();
                await healthCheck.Verify(prefix.Replace("http://", string.Empty).TrimEnd('/'), new[] { HealthCheckType.SECURITYTXT });
                Assert.True(healthCheck.SecurityTXTAnalysis.RecordPresent);
                Assert.False(healthCheck.SecurityTXTAnalysis.RecordValid);
            } finally {
                listener.Stop();
                await serverTask;
            }
        }

        [Fact]
        public async Task DuplicateTagsMakeRecordInvalid() {
            using var listener = StartListener(out var prefix);
            var expires = DateTime.UtcNow.AddDays(30).ToString("yyyy-MM-ddTHH:mm:ssZ");
            var content = $"Contact: mailto:admin@example.com\nExpires: {expires}\nExpires: {expires}";
            var serverTask = Task.Run(async () => {
                try {
                    var ctx = await listener.GetContextAsync();
                    ctx.Response.StatusCode = 200;
                    ctx.Response.ContentType = "text/plain";
                    var buffer = Encoding.UTF8.GetBytes(content);
                    await ctx.Response.OutputStream.WriteAsync(buffer, 0, buffer.Length);
                    ctx.Response.Close();
                } catch (ObjectDisposedException) {
                    // listener stopped before context was retrieved
                } catch (HttpListenerException) {
                    // listener stopped before context was retrieved
                }
            });

            try {
                var healthCheck = new DomainHealthCheck();
                await healthCheck.Verify(prefix.Replace("http://", string.Empty).TrimEnd('/'), new[] { HealthCheckType.SECURITYTXT });
                Assert.True(healthCheck.SecurityTXTAnalysis.RecordPresent);
                Assert.False(healthCheck.SecurityTXTAnalysis.RecordValid);
                Assert.Contains("expires", healthCheck.SecurityTXTAnalysis.DuplicateTags);
            } finally {
                listener.Stop();
                await serverTask;
            }
        }

        [Fact]
        public async Task ExpiredDateMakesRecordInvalid() {
            using var listener = StartListener(out var prefix);
            var expires = DateTime.UtcNow.AddDays(-1).ToString("yyyy-MM-ddTHH:mm:ssZ");
            var content = $"Contact: mailto:admin@example.com\nExpires: {expires}";
            var serverTask = Task.Run(async () => {
                try {
                    var ctx = await listener.GetContextAsync();
                    ctx.Response.StatusCode = 200;
                    ctx.Response.ContentType = "text/plain";
                    var buffer = Encoding.UTF8.GetBytes(content);
                    await ctx.Response.OutputStream.WriteAsync(buffer, 0, buffer.Length);
                    ctx.Response.Close();
                } catch (ObjectDisposedException) {
                    // listener stopped before context was retrieved
                } catch (HttpListenerException) {
                    // listener stopped before context was retrieved
                }
            });

            try {
                var healthCheck = new DomainHealthCheck();
                await healthCheck.Verify(prefix.Replace("http://", string.Empty).TrimEnd('/'), new[] { HealthCheckType.SECURITYTXT });
                Assert.True(healthCheck.SecurityTXTAnalysis.RecordPresent);
                Assert.False(healthCheck.SecurityTXTAnalysis.RecordValid);
            } finally {
                listener.Stop();
                await serverTask;
            }
        }

        [Fact]
        public async Task MalformedFileIsInvalid() {
            using var listener = StartListener(out var prefix);
            var content = "Contact: not-a-valid-contact";
            var serverTask = Task.Run(async () => {
                try {
                    var ctx = await listener.GetContextAsync();
                    ctx.Response.StatusCode = 200;
                    ctx.Response.ContentType = "text/plain";
                    var buffer = Encoding.UTF8.GetBytes(content);
                    await ctx.Response.OutputStream.WriteAsync(buffer, 0, buffer.Length);
                    ctx.Response.Close();
                } catch (ObjectDisposedException) {
                    // listener stopped before context was retrieved
                } catch (HttpListenerException) {
                    // listener stopped before context was retrieved
                }
            });

            try {
                var healthCheck = new DomainHealthCheck();
                await healthCheck.Verify(prefix.Replace("http://", string.Empty).TrimEnd('/'), new[] { HealthCheckType.SECURITYTXT });
                Assert.True(healthCheck.SecurityTXTAnalysis.RecordPresent);
                Assert.False(healthCheck.SecurityTXTAnalysis.RecordValid);
            } finally {
                listener.Stop();
                await serverTask;
            }
        }

        [Fact]
        public async Task CachedSecurityTxtReusedUntilExpiration() {
            SecurityTXTAnalysis.ClearCache();
            using var listener = StartListener(out var prefix);

            var expires = DateTime.UtcNow.AddSeconds(2).ToString("yyyy-MM-ddTHH:mm:ssZ");
            var content = $"Contact: mailto:admin@example.com\nExpires: {expires}";
            int hitCount = 0;
            var serverTask = Task.Run(async () => {
                while (listener.IsListening) {
                    try {
                        var ctx = await listener.GetContextAsync();
                        hitCount++;
                        ctx.Response.StatusCode = 200;
                        ctx.Response.ContentType = "text/plain";
                        var buffer = Encoding.UTF8.GetBytes(content);
                        await ctx.Response.OutputStream.WriteAsync(buffer, 0, buffer.Length);
                        ctx.Response.Close();
                    } catch (ObjectDisposedException) {
                        break;
                    } catch (HttpListenerException) {
                        break;
                    }
                }
            });

            try {
                var healthCheck = new DomainHealthCheck();
                var domain = prefix.Replace("http://", string.Empty).TrimEnd('/');
                await healthCheck.Verify(domain, new[] { HealthCheckType.SECURITYTXT });
                await healthCheck.Verify(domain, new[] { HealthCheckType.SECURITYTXT });

                Assert.Equal(1, hitCount);

                await Task.Delay(2100);
                await healthCheck.Verify(domain, new[] { HealthCheckType.SECURITYTXT });

                Assert.Equal(2, hitCount);
            } finally {
                listener.Stop();
                await Task.Delay(50);
            }
        }

        [Fact]
        public async Task NoContentTypeHeaderDoesNotThrow() {
            using var listener = StartListener(out var prefix);
            var content = "Contact: mailto:admin@example.com";
            var serverTask = Task.Run(async () => {
                try {
                    var ctx = await listener.GetContextAsync();
                    ctx.Response.StatusCode = 200;
                    var buffer = Encoding.UTF8.GetBytes(content);
                    await ctx.Response.OutputStream.WriteAsync(buffer, 0, buffer.Length);
                    ctx.Response.Close();
                } catch (ObjectDisposedException) {
                    // listener stopped before context was retrieved
                } catch (HttpListenerException) {
                    // listener stopped before context was retrieved
                }
            });

            try {
                var healthCheck = new DomainHealthCheck();
                var ex = await Record.ExceptionAsync(() =>
                    healthCheck.Verify(prefix.Replace("http://", string.Empty).TrimEnd('/'),
                        new[] { HealthCheckType.SECURITYTXT }));
                Assert.Null(ex);
            } finally {
                listener.Stop();
                await serverTask;
            }
        }

        [Fact]
        public async Task ConstrainedClientFollowsRedirectsThroughTheSameHandler() {
            SecurityTXTAnalysis.ClearCache();
            var requests = new List<Uri>();
            var expires = DateTime.UtcNow.AddDays(30).ToString("yyyy-MM-ddTHH:mm:ssZ");
            var content = $"Contact: mailto:admin@example.com\nExpires: {expires}";
            var analysis = new SecurityTXTAnalysis {
                HttpHandlerFactory = () => new HttpStubMessageHandler((request, _) => {
                    requests.Add(request.RequestUri!);
                    if (request.RequestUri!.Host == "example.com") {
                        var redirect = new HttpResponseMessage(HttpStatusCode.Found);
                        redirect.Headers.Location = new Uri("https://security.example.net/security.txt");
                        return redirect;
                    }
                    return new HttpResponseMessage(HttpStatusCode.OK) {
                        Content = new StringContent(content, Encoding.UTF8, "text/plain")
                    };
                })
            };

            await analysis.AnalyzeSecurityTxtRecord("example.com", new InternalLogger());

            Assert.Equal(2, requests.Count);
            Assert.True(analysis.RecordPresent);
            Assert.Equal("https://security.example.net/security.txt", analysis.Url);
            Assert.Contains("admin@example.com", analysis.ContactEmail);
        }

        [Fact]
        public async Task RepeatedContactsKeepTheRecordValid() {
            SecurityTXTAnalysis.ClearCache();
            var content = "Contact: mailto:security@example.com\nContact: https://example.com/report\n" +
                $"Expires: {DateTime.UtcNow.AddDays(30):yyyy-MM-ddTHH:mm:ssZ}";
            var analysis = new SecurityTXTAnalysis {
                HttpHandlerFactory = () => new HttpStubMessageHandler((_, _) => new HttpResponseMessage(HttpStatusCode.OK) {
                    Content = new StringContent(content, Encoding.UTF8, "text/plain")
                })
            };

            await analysis.AnalyzeSecurityTxtRecord("example.com", new InternalLogger());

            Assert.True(analysis.RecordValid);
            Assert.Empty(analysis.DuplicateTags);
        }

        [Fact]
        public async Task OversizedBufferedFileIsNotParsed() {
            SecurityTXTAnalysis.ClearCache();
            var analysis = new SecurityTXTAnalysis {
                HttpHandlerFactory = () => new HttpStubMessageHandler((_, _) => {
                    var content = new StringContent("Contact: mailto:security@example.com\n" + new string('#', 300 * 1024), Encoding.UTF8, "text/plain");
                    content.LoadIntoBufferAsync().GetAwaiter().GetResult();
                    return new HttpResponseMessage(HttpStatusCode.OK) { Content = content };
                })
            };

            await analysis.AnalyzeSecurityTxtRecord("example.com", new InternalLogger());

            Assert.False(analysis.RecordPresent);
        }

        [Fact]
        public async Task SignedSecurityTxtWarnsWhenPgpVerificationIsUnavailable() {
            using var listener = StartListener(out var prefix);
            var expires = DateTime.UtcNow.AddDays(30).ToString("yyyy-MM-ddTHH:mm:ssZ");
            var content =
                $"""
                -----BEGIN PGP SIGNED MESSAGE-----
                Hash: SHA256

                Contact: mailto:admin@example.com
                Expires: {expires}
                -----BEGIN PGP SIGNATURE-----
                placeholder
                -----END PGP SIGNATURE-----
                """;
            var serverTask = Task.Run(async () => {
                try {
                    var ctx = await listener.GetContextAsync();
                    ctx.Response.StatusCode = 200;
                    ctx.Response.ContentType = "text/plain";
                    var buffer = Encoding.UTF8.GetBytes(content);
                    await ctx.Response.OutputStream.WriteAsync(buffer, 0, buffer.Length);
                    ctx.Response.Close();
                } catch (ObjectDisposedException) {
                    // listener stopped before context was retrieved
                } catch (HttpListenerException) {
                    // listener stopped before context was retrieved
                }
            });

            try {
                var warnings = new List<LogEventArgs>();
                var logger = new InternalLogger();
                logger.OnWarningMessage += (_, args) => warnings.Add(args);
                var analysis = new SecurityTXTAnalysis();

                await analysis.AnalyzeSecurityTxtRecord(
                    prefix.Replace("http://", string.Empty).TrimEnd('/'),
                    logger,
                    pgpPublicKey: "-----BEGIN PGP PUBLIC KEY BLOCK-----");

                Assert.True(analysis.PGPSigned);
                Assert.True(analysis.RecordValid);
                Assert.Contains("admin@example.com", analysis.ContactEmail);
                Assert.Contains(
                    warnings,
                    warning => warning.Code == SecurityTxtCodes.SignatureVerifyFailed &&
                               (warning.FullMessage.Contains("no verifier is registered", StringComparison.OrdinalIgnoreCase) ||
                                warning.FullMessage.Contains("PGP signature verification failed", StringComparison.OrdinalIgnoreCase)));
            } finally {
                listener.Stop();
                await serverTask;
            }
        }

        private static int GetFreePort() {
            return PortHelper.GetFreePort();
        }

        [Fact]
        public async Task RepeatedCheckReadsEachFileOnItsOwn() {
            var expires = DateTime.UtcNow.AddDays(30).ToString("yyyy-MM-ddTHH:mm:ssZ");
            var suffix = Guid.NewGuid().ToString("N");
            var complete = $"complete-{suffix}.example";
            var analysis = new SecurityTXTAnalysis {
                HttpHandlerFactory = () => new FileHandler(host => host == complete
                    ? $"Contact: mailto:admin@example.com\nExpires: {expires}" : $"Expires: {expires}")
            };
            for (var run = 0; run < 2; run++) {
                // The second run reads the cached file.
                await analysis.AnalyzeSecurityTxtRecord(complete, new InternalLogger());
                Assert.True(analysis.RecordValid);
                Assert.Equal("admin@example.com", Assert.Single(analysis.ContactEmail));
                Assert.Single(analysis.Assessments, item => item.Code == SecurityTxtCodes.RecordPresent);
            }

            await analysis.AnalyzeSecurityTxtRecord($"incomplete-{suffix}.example", new InternalLogger());
            Assert.Empty(analysis.ContactEmail);
            Assert.False(analysis.RecordValid);
        }

        private sealed class FileHandler(Func<string, string> content) : HttpMessageHandler {
            protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
                Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK) {
                    RequestMessage = request,
                    Content = new StringContent(content(request.RequestUri!.Host), Encoding.UTF8, "text/plain")
                });
        }

        private static HttpListener StartListener(out string prefix) {
            Skip.If(!HttpListener.IsSupported, "HttpListener not supported");
            while (true) {
                var port = GetFreePort();
                prefix = $"http://127.0.0.1:{port}/";
                var l = new HttpListener();
                l.Prefixes.Add(prefix);
                try {
                    l.Start();
                    PortHelper.ReleasePort(port);
                    return l;
                } catch (HttpListenerException) {
                    l.Close();
                    PortHelper.ReleasePort(port);
                }
            }
        }
    }
}
