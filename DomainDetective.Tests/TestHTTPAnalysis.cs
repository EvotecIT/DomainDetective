using System;
using System.Net;
using System.Collections.Generic;
using System.Net.Http;
using System.Reflection;
using System.Text;
using System.Threading.Tasks;
using System.IO;
using DomainDetective;
using Xunit.Sdk;

namespace DomainDetective.Tests {
    [Collection("HttpListener")]
    public class TestHTTPAnalysis {
        [Fact]
        public async Task DetectStatusCodeAndHsts() {
            Skip.If(!HttpListener.IsSupported, "HttpListener not supported");
            using var listener = new HttpListener();
            var port = GetFreePort();
            var prefix = $"http://localhost:{port}/";
            listener.Prefixes.Add(prefix);
            listener.Start();
            PortHelper.ReleasePort(port);
            var serverTask = Task.Run(async () => {
                var ctx = await listener.GetContextAsync();
                ctx.Response.StatusCode = 200;
                ctx.Response.Headers.Add("Strict-Transport-Security", "max-age=31536000");
                ctx.Response.Headers.Add("X-XSS-Protection", "1; mode=block");
                ctx.Response.Headers.Add("Expect-CT", "max-age=86400, enforce");
                ctx.Response.Headers.Add("Content-Security-Policy", "default-src 'self'");
                ctx.Response.Headers.Add("X-Content-Type-Options", "nosniff");
                ctx.Response.Headers.Add("X-Frame-Options", "DENY");
                ctx.Response.Headers.Add("Referrer-Policy", "no-referrer");
                ctx.Response.Headers.Add("Permissions-Policy", "geolocation=()" );
                ctx.Response.Headers.Add("X-Permitted-Cross-Domain-Policies", "none");
                ctx.Response.Headers.Add("Cross-Origin-Opener-Policy", "same-origin");
                ctx.Response.Headers.Add("Cross-Origin-Embedder-Policy", "require-corp");
                ctx.Response.Headers.Add("Cross-Origin-Resource-Policy", "same-origin");
                ctx.Response.Headers.Add("Origin-Agent-Cluster", "?1");
                var buffer = Encoding.UTF8.GetBytes("ok");
                await ctx.Response.OutputStream.WriteAsync(buffer, 0, buffer.Length);
                ctx.Response.Close();
            });

            try {
                var analysis = new HttpAnalysis();
                await analysis.AnalyzeUrl(prefix, true, new InternalLogger(), collectHeaders: true, captureBody: true);
                Assert.True(analysis.IsReachable);
                Assert.Equal(200, analysis.StatusCode);
                Assert.True(analysis.ResponseTime > TimeSpan.Zero);
                Assert.True(analysis.HstsPresent);
                Assert.True(analysis.XssProtectionPresent);
                Assert.True(analysis.ExpectCtPresent);
                Assert.Equal(analysis.ProtocolVersion >= new Version(2, 0), analysis.Http2Supported);
                Assert.Equal("default-src 'self'", analysis.SecurityHeaders["Content-Security-Policy"].Value);
                Assert.Equal("1; mode=block", analysis.SecurityHeaders["X-XSS-Protection"].Value);
                Assert.Equal("max-age=86400, enforce", analysis.SecurityHeaders["Expect-CT"].Value);
                Assert.Equal(86400, analysis.ExpectCtMaxAge);
                Assert.Null(analysis.ExpectCtReportUri);
                Assert.Equal("nosniff", analysis.SecurityHeaders["X-Content-Type-Options"].Value);
                Assert.Equal("DENY", analysis.SecurityHeaders["X-Frame-Options"].Value);
                Assert.Equal("no-referrer", analysis.SecurityHeaders["Referrer-Policy"].Value);
                Assert.Equal("geolocation=()", analysis.SecurityHeaders["Permissions-Policy"].Value);
                Assert.Equal("max-age=31536000", analysis.SecurityHeaders["Strict-Transport-Security"].Value);
                Assert.Equal("none", analysis.SecurityHeaders["X-Permitted-Cross-Domain-Policies"].Value);
                Assert.Equal("none", analysis.XPermittedCrossDomainPolicies);
                Assert.Equal("same-origin", analysis.SecurityHeaders["Cross-Origin-Opener-Policy"].Value);
                Assert.Equal("require-corp", analysis.SecurityHeaders["Cross-Origin-Embedder-Policy"].Value);
                Assert.Equal("same-origin", analysis.SecurityHeaders["Cross-Origin-Resource-Policy"].Value);
                Assert.Equal("?1", analysis.SecurityHeaders["Origin-Agent-Cluster"].Value);
                Assert.True(analysis.PermissionsPolicyPresent);
                Assert.Contains("geolocation", analysis.PermissionsPolicy.Keys);
                Assert.Equal(string.Empty, analysis.PermissionsPolicy["geolocation"]);
                Assert.Equal("no-referrer", analysis.ReferrerPolicy);
                Assert.Equal("DENY", analysis.XFrameOptions);
                Assert.Equal("same-origin", analysis.CrossOriginOpenerPolicy);
                Assert.Equal("require-corp", analysis.CrossOriginEmbedderPolicy);
                Assert.Equal("same-origin", analysis.CrossOriginResourcePolicy);
                Assert.True(analysis.OriginAgentClusterPresent);
                Assert.True(analysis.OriginAgentClusterEnabled);
                Assert.Equal(31536000, analysis.HstsMaxAge);
                Assert.False(analysis.HstsIncludesSubDomains);
                Assert.False(analysis.HstsTooShort);
                Assert.Equal("ok", analysis.Body);
                Assert.Single(analysis.MissingSecurityHeaders, "Public-Key-Pins");
            } finally {
                listener.Stop();
                await serverTask;
            }
        }

        [Fact]
        public async Task NotFoundStatusSetsIsReachableFalse() {
            Skip.If(!HttpListener.IsSupported, "HttpListener not supported");
            using var listener = new HttpListener();
            var port = GetFreePort();
            var prefix = $"http://localhost:{port}/";
            listener.Prefixes.Add(prefix);
            listener.Start();
            PortHelper.ReleasePort(port);
            var serverTask = Task.Run(async () => {
                var ctx = await listener.GetContextAsync();
                ctx.Response.StatusCode = 404;
                ctx.Response.Close();
            });

            try {
                var analysis = new HttpAnalysis();
                await analysis.AnalyzeUrl(prefix, false, new InternalLogger());
                Assert.False(analysis.IsReachable);
                Assert.Equal(404, analysis.StatusCode);
                Assert.Null(analysis.ProtocolVersion);
            } finally {
                listener.Stop();
                await serverTask;
            }
        }

        [Fact]
        public async Task UnreachableHostSetsIsReachableFalse() {
            var analysis = new HttpAnalysis();
            var port = GetFreePort();
            var url = $"http://localhost:{port}/";
            await analysis.AnalyzeUrl(url, false, new InternalLogger());
            PortHelper.ReleasePort(port);
            Assert.False(analysis.IsReachable);
            Assert.False(string.IsNullOrEmpty(analysis.FailureReason));
            Assert.Null(analysis.ProtocolVersion);
        }

        [Fact]
        public async Task DoesNotCollectHeadersWhenDisabled() {
            Skip.If(!HttpListener.IsSupported, "HttpListener not supported");
            using var listener = new HttpListener();
            var port = GetFreePort();
            var prefix = $"http://localhost:{port}/";
            listener.Prefixes.Add(prefix);
            listener.Start();
            PortHelper.ReleasePort(port);
            var serverTask = Task.Run(async () => {
                var ctx = await listener.GetContextAsync();
                ctx.Response.StatusCode = 200;
                ctx.Response.Headers.Add("Content-Security-Policy", "default-src 'self'");
                ctx.Response.Headers.Add("X-XSS-Protection", "1; mode=block");
                ctx.Response.Headers.Add("Expect-CT", "max-age=86400, enforce");
                ctx.Response.Close();
            });

            try {
                var analysis = new HttpAnalysis();
                await analysis.AnalyzeUrl(prefix, false, new InternalLogger());
                Assert.True(analysis.SecurityHeaders.Count == 0);
                Assert.True(analysis.MissingSecurityHeaders.Count == 0);
                Assert.False(analysis.XssProtectionPresent);
                Assert.False(analysis.ExpectCtPresent);
                Assert.False(analysis.PermissionsPolicyPresent);
                Assert.Empty(analysis.PermissionsPolicy);
                Assert.Null(analysis.ReferrerPolicy);
                Assert.Null(analysis.XFrameOptions);
                Assert.Null(analysis.XPermittedCrossDomainPolicies);
            } finally {
                listener.Stop();
                await serverTask;
            }
        }

        [Fact]
        public async Task FollowsRedirectsWhenUsingHttp3() {
            Skip.If(!HttpListener.IsSupported, "HttpListener not supported");
            using var listener1 = new HttpListener();
            var port1 = GetFreePort();
            var prefix1 = $"http://localhost:{port1}/";
            listener1.Prefixes.Add(prefix1);
            listener1.Start();
            PortHelper.ReleasePort(port1);

            using var listener2 = new HttpListener();
            var port2 = GetFreePort();
            var prefix2 = $"http://localhost:{port2}/";
            listener2.Prefixes.Add(prefix2);
            listener2.Start();
            PortHelper.ReleasePort(port2);

            var task1 = Task.Run(async () => {
                var ctx = await listener1.GetContextAsync();
                ctx.Response.StatusCode = 302;
                ctx.Response.RedirectLocation = prefix2;
                ctx.Response.Close();
            });

            var task2 = Task.Run(async () => {
                var ctx = await listener2.GetContextAsync();
                ctx.Response.StatusCode = 200;
                var buffer = Encoding.UTF8.GetBytes("ok");
                await ctx.Response.OutputStream.WriteAsync(buffer, 0, buffer.Length);
                ctx.Response.Close();
            });

            try {
                var analysis = new HttpAnalysis();
                await analysis.AnalyzeUrl(prefix1, false, new InternalLogger());
                Assert.True(analysis.IsReachable);
                Assert.Equal(200, analysis.StatusCode);
            } finally {
                listener1.Stop();
                listener2.Stop();
                await Task.WhenAll(task1, task2);
            }
        }

#if NET8_0_OR_GREATER
        [Fact]
        public async Task NotesHttp3DowngradeWithoutAWarning() {
            Skip.If(!HttpListener.IsSupported, "HttpListener not supported");
            using var listener = new HttpListener();
            var port = GetFreePort();
            var prefix = $"http://localhost:{port}/";
            listener.Prefixes.Add(prefix);
            listener.Start();
            PortHelper.ReleasePort(port);
            var serverTask = Task.Run(async () => {
                var ctx = await listener.GetContextAsync();
                ctx.Response.StatusCode = 200;
                ctx.Response.Close();
            });

            try {
                var logger = new InternalLogger();
                var warnings = new List<LogEventArgs>();
                var notes = new List<LogEventArgs>();
                logger.OnWarningMessage += (_, e) => warnings.Add(e);
                logger.OnInformationMessage += (_, e) => notes.Add(e);
                var analysis = new HttpAnalysis();
                await analysis.AnalyzeUrl(prefix, false, logger);
                // HTTP/3 is optional: answering over HTTP/2 is noted, not warned about.
                Assert.Contains(notes, w => w.FullMessage.Contains("HTTP/3"));
                Assert.DoesNotContain(warnings, w => w.FullMessage.Contains("HTTP/3"));
            } finally {
                listener.Stop();
                await serverTask;
            }
        }
#endif

        [Fact]
        public async Task ThrowsWhenMaxRedirectsExceeded() {
            Skip.If(!HttpListener.IsSupported, "HttpListener not supported");
            using var listener = new HttpListener();
            var port = GetFreePort();
            var prefix = $"http://localhost:{port}/";
            listener.Prefixes.Add(prefix);
            listener.Start();
            PortHelper.ReleasePort(port);

            using var cts = new CancellationTokenSource();
            var serverTask = Task.Run(async () => {
                while (!cts.IsCancellationRequested) {
                    HttpListenerContext ctx;
                    try {
                        ctx = await listener.GetContextAsync();
                    } catch (HttpListenerException) when (cts.IsCancellationRequested) {
                        break;
                    } catch (ObjectDisposedException) {
                        break;
                    }

                    ctx.Response.StatusCode = 302;
                    ctx.Response.RedirectLocation = prefix;
                    ctx.Response.Close();
                }
            });

            try {
                var analysis = new HttpAnalysis { MaxRedirects = 2 };
                await Assert.ThrowsAsync<InvalidOperationException>(() => analysis.AnalyzeUrl(prefix, false, new InternalLogger()));
            } finally {
                cts.Cancel();
                listener.Close();
                await serverTask;
            }
        }

        [Fact]
        public async Task DetectsRedirectLoop() {
            Skip.If(!HttpListener.IsSupported, "HttpListener not supported");
            using var listener1 = new HttpListener();
            var port1 = GetFreePort();
            var prefix1 = $"http://localhost:{port1}/";
            listener1.Prefixes.Add(prefix1);
            listener1.Start();
            PortHelper.ReleasePort(port1);

            using var listener2 = new HttpListener();
            var port2 = GetFreePort();
            var prefix2 = $"http://localhost:{port2}/";
            listener2.Prefixes.Add(prefix2);
            listener2.Start();
            PortHelper.ReleasePort(port2);

            var task1 = Task.Run(async () => {
                var ctx = await listener1.GetContextAsync();
                ctx.Response.StatusCode = 302;
                ctx.Response.RedirectLocation = prefix2;
                ctx.Response.Close();
            });

            var task2 = Task.Run(async () => {
                var ctx = await listener2.GetContextAsync();
                ctx.Response.StatusCode = 302;
                ctx.Response.RedirectLocation = prefix1;
                ctx.Response.Close();
            });

            try {
                var analysis = new HttpAnalysis();
                await Assert.ThrowsAsync<InvalidOperationException>(() => analysis.AnalyzeUrl(prefix1, false, new InternalLogger()));
                Assert.Contains(prefix1, analysis.VisitedUrls);
                Assert.Contains(prefix2, analysis.VisitedUrls);
            } finally {
                listener1.Stop();
                listener2.Stop();
                await Task.WhenAll(task1, task2);
            }
        }

        [Fact]
        public async Task TimeoutSetsFailureReason() {
            Skip.If(!HttpListener.IsSupported, "HttpListener not supported");
            using var listener = new HttpListener();
            var port = GetFreePort();
            var prefix = $"http://localhost:{port}/";
            listener.Prefixes.Add(prefix);
            listener.Start();
            PortHelper.ReleasePort(port);
            var tcs = new TaskCompletionSource<object?>();
            var serverTask = Task.Run(async () => {
                try {
                    var ctx = await listener.GetContextAsync();
                    await tcs.Task;
                    ctx.Response.StatusCode = 200;
                    ctx.Response.Close();
                } catch (HttpListenerException) {
                    // Ignore aborted requests when the client times out
                }
            });

            try {
                var analysis = new HttpAnalysis { Timeout = TimeSpan.FromMilliseconds(200) };
                await analysis.AnalyzeUrl(prefix, false, new InternalLogger());
                Assert.False(analysis.IsReachable);
                Assert.False(string.IsNullOrEmpty(analysis.FailureReason));
            } finally {
                tcs.TrySetResult(null);
                listener.Stop();
                await serverTask;
            }
        }

        [Fact]
        public async Task DetectsHstsTooShortAndIncludesSubDomains() {
            Skip.If(!HttpListener.IsSupported, "HttpListener not supported");
            using var listener = new HttpListener();
            var port = GetFreePort();
            var prefix = $"http://localhost:{port}/";
            listener.Prefixes.Add(prefix);
            listener.Start();
            PortHelper.ReleasePort(port);
            var serverTask = Task.Run(async () => {
                var ctx = await listener.GetContextAsync();
                ctx.Response.StatusCode = 200;
                ctx.Response.Headers.Add("Strict-Transport-Security", "max-age=1000; includeSubDomains");
                ctx.Response.Close();
            });

            try {
                var analysis = new HttpAnalysis();
                await analysis.AnalyzeUrl(prefix, true, new InternalLogger(), collectHeaders: true);
                Assert.True(analysis.HstsPresent);
                Assert.Equal(1000, analysis.HstsMaxAge);
                Assert.True(analysis.HstsIncludesSubDomains);
                Assert.True(analysis.HstsTooShort);
                Assert.Contains("Content-Security-Policy", analysis.MissingSecurityHeaders);
                Assert.Contains("Origin-Agent-Cluster", analysis.MissingSecurityHeaders);
                Assert.Contains("X-Permitted-Cross-Domain-Policies", analysis.MissingSecurityHeaders);
                Assert.Null(analysis.XPermittedCrossDomainPolicies);
            } finally {
                listener.Stop();
                await serverTask;
            }
        }

        [Fact]
        public async Task HstsHeaderFromPreloadSiteIsEligible() {
            Skip.If(!HttpListener.IsSupported, "HttpListener not supported");
            using var listener = new HttpListener();
            var port = GetFreePort();
            var prefix = $"http://localhost:{port}/";
            listener.Prefixes.Add(prefix);
            listener.Start();
            PortHelper.ReleasePort(port);
            var serverTask = Task.Run(async () => {
                var ctx = await listener.GetContextAsync();
                ctx.Response.StatusCode = 200;
                ctx.Response.Headers.Add("Strict-Transport-Security", "max-age=63072000; includeSubDomains; preload");
                ctx.Response.Close();
            });

            try {
                var analysis = new HttpAnalysis();
                await analysis.AnalyzeUrl(prefix, true, new InternalLogger(), collectHeaders: true);
                Assert.True(analysis.HstsPreloadDirectivePresent);
                Assert.True(analysis.HstsPreloadEligible);
                Assert.False(analysis.HstsTooShort);
            } finally {
                listener.Stop();
                await serverTask;
            }
        }

        [Fact]
        public async Task HstsHeaderFiveMinutesNotEligibleForPreload() {
            Skip.If(!HttpListener.IsSupported, "HttpListener not supported");
            using var listener = new HttpListener();
            var port = GetFreePort();
            var prefix = $"http://localhost:{port}/";
            listener.Prefixes.Add(prefix);
            listener.Start();
            PortHelper.ReleasePort(port);
            var serverTask = Task.Run(async () => {
                var ctx = await listener.GetContextAsync();
                ctx.Response.StatusCode = 200;
                ctx.Response.Headers.Add("Strict-Transport-Security", "max-age=300; includeSubDomains");
                ctx.Response.Close();
            });

            try {
                var analysis = new HttpAnalysis();
                await analysis.AnalyzeUrl(prefix, true, new InternalLogger(), collectHeaders: true);
                Assert.False(analysis.HstsPreloadDirectivePresent);
                Assert.False(analysis.HstsPreloadEligible);
                Assert.True(analysis.HstsTooShort);
            } finally {
                listener.Stop();
                await serverTask;
            }
        }

        [Fact]
        public async Task DetectsUnsafeContentSecurityPolicyDirectives() {
            Skip.If(!HttpListener.IsSupported, "HttpListener not supported");
            using var listener = new HttpListener();
            var port = GetFreePort();
            var prefix = $"http://localhost:{port}/";
            listener.Prefixes.Add(prefix);
            listener.Start();
            PortHelper.ReleasePort(port);
            var serverTask = Task.Run(async () => {
                var ctx = await listener.GetContextAsync();
                ctx.Response.StatusCode = 200;
                ctx.Response.Headers.Add("Content-Security-Policy", "default-src 'self'; script-src 'unsafe-inline'");
                ctx.Response.Close();
            });

            try {
                var analysis = new HttpAnalysis();
                await analysis.AnalyzeUrl(prefix, false, new InternalLogger(), collectHeaders: true);
                Assert.True(analysis.CspUnsafeDirectives);
            } finally {
                listener.Stop();
                await serverTask;
            }
        }

        [Fact]
        public async Task ParsesExpectCtReportUri() {
            Skip.If(!HttpListener.IsSupported, "HttpListener not supported");
            using var listener = new HttpListener();
            var port = GetFreePort();
            var prefix = $"http://localhost:{port}/";
            listener.Prefixes.Add(prefix);
            listener.Start();
            PortHelper.ReleasePort(port);
            var serverTask = Task.Run(async () => {
                var ctx = await listener.GetContextAsync();
                ctx.Response.StatusCode = 200;
                ctx.Response.Headers.Add("Expect-CT", "max-age=10, report-uri=\"https://example.com/report\"");
                ctx.Response.Close();
            });

            try {
                var analysis = new HttpAnalysis();
                await analysis.AnalyzeUrl(prefix, false, new InternalLogger(), collectHeaders: true);
                Assert.True(analysis.ExpectCtPresent);
                Assert.Equal(10, analysis.ExpectCtMaxAge);
                Assert.Equal("https://example.com/report", analysis.ExpectCtReportUri);
            } finally {
                listener.Stop();
                await serverTask;
            }
        }

        [Fact]
        public async Task ParsesPermissionsPolicyDirectives() {
            Skip.If(!HttpListener.IsSupported, "HttpListener not supported");
            using var listener = new HttpListener();
            var port = GetFreePort();
            var prefix = $"http://localhost:{port}/";
            listener.Prefixes.Add(prefix);
            listener.Start();
            PortHelper.ReleasePort(port);
            var serverTask = Task.Run(async () => {
                var ctx = await listener.GetContextAsync();
                ctx.Response.StatusCode = 200;
                ctx.Response.Headers.Add("Permissions-Policy", "geolocation=(), microphone=(self \"https://example.com\")");
                ctx.Response.Close();
            });

            try {
                var analysis = new HttpAnalysis();
                await analysis.AnalyzeUrl(prefix, false, new InternalLogger(), collectHeaders: true);
                Assert.True(analysis.PermissionsPolicyPresent);
                Assert.Equal(string.Empty, analysis.PermissionsPolicy["geolocation"]);
                Assert.Equal("self https://example.com", analysis.PermissionsPolicy["microphone"]);
                Assert.Contains(analysis.Assessments, a => a.Code == HttpCodes.PermissionsPolicyPresent);
            } finally {
                listener.Stop();
                await serverTask;
            }
        }

        [Fact]
        public async Task PermissionsPolicyDirectiveWithoutValueIsWeak() {
            Skip.If(!HttpListener.IsSupported, "HttpListener not supported");
            using var listener = new HttpListener();
            var port = GetFreePort();
            var prefix = $"http://localhost:{port}/";
            listener.Prefixes.Add(prefix);
            listener.Start();
            PortHelper.ReleasePort(port);
            var serverTask = Task.Run(async () => {
                var ctx = await listener.GetContextAsync();
                ctx.Response.StatusCode = 200;
                ctx.Response.Headers.Add("Permissions-Policy", "camera=");
                ctx.Response.Close();
            });

            try {
                var analysis = new HttpAnalysis();
                await analysis.AnalyzeUrl(prefix, false, new InternalLogger(), collectHeaders: true);
                Assert.Contains(analysis.Assessments, a => a.Code == HttpCodes.PermissionsPolicyWeak);
                Assert.DoesNotContain(analysis.Assessments, a => a.Code == HttpCodes.PermissionsPolicyPresent);
            } finally {
                listener.Stop();
                await serverTask;
            }
        }

        [Fact]
        public async Task ParsesOriginAgentClusterDisabled() {
            Skip.If(!HttpListener.IsSupported, "HttpListener not supported");
            using var listener = new HttpListener();
            var port = GetFreePort();
            var prefix = $"http://localhost:{port}/";
            listener.Prefixes.Add(prefix);
            listener.Start();
            PortHelper.ReleasePort(port);
            var serverTask = Task.Run(async () => {
                var ctx = await listener.GetContextAsync();
                ctx.Response.StatusCode = 200;
                ctx.Response.Headers.Add("Origin-Agent-Cluster", "?0");
                ctx.Response.Close();
            });

            try {
                var analysis = new HttpAnalysis();
                await analysis.AnalyzeUrl(prefix, false, new InternalLogger(), collectHeaders: true);
                Assert.True(analysis.OriginAgentClusterPresent);
                Assert.False(analysis.OriginAgentClusterEnabled);
            } finally {
                listener.Stop();
                await serverTask;
            }
        }

        [Fact]
        public async Task DetectsPublicKeyPinsHeaderWithWarning() {
            Skip.If(!HttpListener.IsSupported, "HttpListener not supported");
            using var listener = new HttpListener();
            var port = GetFreePort();
            var prefix = $"http://localhost:{port}/";
            listener.Prefixes.Add(prefix);
            listener.Start();
            PortHelper.ReleasePort(port);
            var serverTask = Task.Run(async () => {
                var ctx = await listener.GetContextAsync();
                ctx.Response.StatusCode = 200;
                ctx.Response.Headers.Add("Public-Key-Pins", "pin-sha256=\"abc\"; max-age=1000");
                ctx.Response.Close();
            });

            try {
                var logger = new InternalLogger();
                var warnings = new List<LogEventArgs>();
                logger.OnWarningMessage += (_, e) => warnings.Add(e);
                var analysis = new HttpAnalysis();
                await analysis.AnalyzeUrl(prefix, false, logger, collectHeaders: true);
                var pkpProp = typeof(HttpAnalysis).GetProperty("PublicKeyPinsPresent");
                var pkp = (bool)(pkpProp?.GetValue(analysis) ?? false);
                Assert.True(pkp);
                Assert.Contains(warnings, w => w.FullMessage.Contains("deprecated"));
            } finally {
                listener.Stop();
                await serverTask;
            }
        }

        [Fact]
        public async Task CollectsUnknownHstsDirectives() {
            Skip.If(!HttpListener.IsSupported, "HttpListener not supported");
            using var listener = new HttpListener();
            var port = GetFreePort();
            var prefix = $"http://localhost:{port}/";
            listener.Prefixes.Add(prefix);
            listener.Start();
            PortHelper.ReleasePort(port);
            var serverTask = Task.Run(async () => {
                var ctx = await listener.GetContextAsync();
                ctx.Response.StatusCode = 200;
                ctx.Response.Headers.Add("Strict-Transport-Security", "max-age=1000; includeSubDomains; foo");
                ctx.Response.Close();
            });

            try {
                var analysis = new HttpAnalysis();
                await analysis.AnalyzeUrl(prefix, true, new InternalLogger(), collectHeaders: true);
                Assert.Contains("foo", analysis.UnknownHstsDirectives);
                Assert.Equal(1000, analysis.HstsMaxAge);
            } finally {
                listener.Stop();
                await serverTask;
            }
        }

        [Fact]
        public async Task InvalidHstsMaxAgeIsCollected() {
            Skip.If(!HttpListener.IsSupported, "HttpListener not supported");
            using var listener = new HttpListener();
            var port = GetFreePort();
            var prefix = $"http://localhost:{port}/";
            listener.Prefixes.Add(prefix);
            listener.Start();
            PortHelper.ReleasePort(port);
            var serverTask = Task.Run(async () => {
                var ctx = await listener.GetContextAsync();
                ctx.Response.StatusCode = 200;
                ctx.Response.Headers.Add("Strict-Transport-Security", "max-age=abc; includeSubDomains");
                ctx.Response.Close();
            });

            try {
                var analysis = new HttpAnalysis();
                await analysis.AnalyzeUrl(prefix, true, new InternalLogger(), collectHeaders: true);
                Assert.Contains("max-age=abc", analysis.UnknownHstsDirectives);
                Assert.Null(analysis.HstsMaxAge);
            } finally {
                listener.Stop();
                await serverTask;
            }
        }

        [Fact]
        public async Task DetectsHstsPreloaded() {
            var preloadPath = Path.Combine(Path.GetTempPath(), $"hsts_preload_{Guid.NewGuid():N}.json");
            File.WriteAllText(preloadPath, "[\"localhost\"]");
            HttpAnalysis.LoadHstsPreloadList(preloadPath);
            using (File.Open(preloadPath, FileMode.Open, FileAccess.ReadWrite, FileShare.None)) { }
            Skip.If(!HttpListener.IsSupported, "HttpListener not supported");
            using var listener = new HttpListener();
            var port = GetFreePort();
            var prefix = $"http://localhost:{port}/";
            listener.Prefixes.Add(prefix);
            listener.Start();
            PortHelper.ReleasePort(port);
            var serverTask = Task.Run(async () => {
                var ctx = await listener.GetContextAsync();
                ctx.Response.StatusCode = 200;
                ctx.Response.Close();
            });

            try {
                var analysis = new HttpAnalysis();
                await analysis.AnalyzeUrl(prefix, false, new InternalLogger());
                Assert.True(analysis.HstsPreloaded);
            } finally {
                listener.Stop();
                await serverTask;
                File.Delete(preloadPath);
            }
        }

        [Fact]
        public void HstsPreloadHonorsIncludeSubDomains() {
            var preloadPath = Path.Combine(Path.GetTempPath(), $"hsts_preload_{Guid.NewGuid():N}.json");
            File.WriteAllText(preloadPath, "{\"entries\":[{\"name\":\"parent.example\",\"includeSubDomains\":true},{\"name\":\"exact.example\",\"includeSubDomains\":false}]}");
            try {
                HttpAnalysis.LoadHstsPreloadList(preloadPath);

                Assert.True(HttpAnalysis.IsHstsPreloadedHost("parent.example"));
                Assert.True(HttpAnalysis.IsHstsPreloadedHost("child.parent.example"));
                Assert.True(HttpAnalysis.IsHstsPreloadedHost("exact.example"));
                Assert.False(HttpAnalysis.IsHstsPreloadedHost("child.exact.example"));
            } finally {
                File.Delete(preloadPath);
                var bundled = Path.Combine(AppContext.BaseDirectory, "hsts_preload.json.gz");
                if (File.Exists(bundled)) HttpAnalysis.LoadHstsPreloadList(bundled);
            }
        }

        [Fact]
        public void BundledHstsSnapshotContainsChromiumPublicSuffixEntries() {
            var bundled = Path.Combine(AppContext.BaseDirectory, "hsts_preload.json.gz");

            Assert.True(new FileInfo(bundled).Length > 500_000);
            HttpAnalysis.LoadHstsPreloadList(bundled);
            Assert.True(HttpAnalysis.IsHstsPreloadedHost("domain-detective-test.dev"));
        }

        [Fact]
        public async Task DoesNotDetectMixedContentOnHttpPage() {
            Skip.If(!HttpListener.IsSupported, "HttpListener not supported");
            using var listener = new HttpListener();
            var port = GetFreePort();
            var prefix = $"http://localhost:{port}/";
            listener.Prefixes.Add(prefix);
            listener.Start();
            PortHelper.ReleasePort(port);
            var serverTask = Task.Run(async () => {
                var ctx = await listener.GetContextAsync();
                ctx.Response.StatusCode = 200;
                var buffer = Encoding.UTF8.GetBytes("<img src=\"http://foo\">\n");
                await ctx.Response.OutputStream.WriteAsync(buffer, 0, buffer.Length);
                ctx.Response.Close();
            });

            try {
                var analysis = new HttpAnalysis();
                await analysis.AnalyzeUrl(prefix, false, new InternalLogger(), captureBody: true);
                Assert.False(analysis.MixedContentDetected);
            } finally {
                listener.Stop();
                await serverTask;
            }
        }

        [Fact]
        public async Task CapturesServerHeader() {
            Skip.If(!HttpListener.IsSupported, "HttpListener not supported");
            using var listener = new HttpListener();
            var port = GetFreePort();
            var prefix = $"http://localhost:{port}/";
            listener.Prefixes.Add(prefix);
            listener.Start();
            PortHelper.ReleasePort(port);
            var serverTask = Task.Run(async () => {
                var ctx = await listener.GetContextAsync();
                ctx.Response.StatusCode = 200;
                ctx.Response.Headers.Add("Server", "TestServer/1.0");
                ctx.Response.Close();
            });

            try {
                var analysis = new HttpAnalysis();
                await analysis.AnalyzeUrl(prefix, false, new InternalLogger());
                Assert.NotNull(analysis.ServerHeader);
                Assert.Contains("TestServer/1.0", analysis.ServerHeader);
            } finally {
                listener.Stop();
                await serverTask;
            }
        }

        private static int GetFreePort() {
            return PortHelper.GetFreePort();
        }
    }
}
