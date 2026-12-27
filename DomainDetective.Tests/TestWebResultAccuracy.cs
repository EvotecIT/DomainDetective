using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Net.Sockets;
using System.Threading;
using System.Threading.Tasks;
using Xunit;

namespace DomainDetective.Tests;

public class TestWebResultAccuracy {
    private sealed class Site : HttpMessageHandler {
        private readonly Func<HttpRequestMessage, HttpResponseMessage> _answer;
        internal Site(Func<HttpRequestMessage, HttpResponseMessage> answer) => _answer = answer;
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) {
            HttpResponseMessage response = _answer(request);
            response.RequestMessage = request;
            return Task.FromResult(response);
        }
    }

    private static HttpResponseMessage Page(string body = "ok", string type = "text/html") =>
        new(HttpStatusCode.OK) { Content = new StringContent(body, System.Text.Encoding.UTF8, type) };

    private static async Task<HttpAnalysis> Headers(params (string Name, string Value)[] headers) {
        var analysis = new HttpAnalysis {
            HttpHandlerFactory = () => new Site(_ => {
                var response = Page();
                foreach (var (name, value) in headers) response.Headers.TryAddWithoutValidation(name, value);
                return response;
            })
        };
        await analysis.AnalyzeUrl("https://example.com/", true, new InternalLogger(), collectHeaders: true);
        return analysis;
    }

    [Theory]
    [InlineData("max-age=\"31536000\"; includeSubDomains; preload", 31536000, true)]
    [InlineData("max-age=99999999999; includeSubDomains; preload", int.MaxValue, true)]
    [InlineData("max-age = 31536000 ; includeSubDomains ; preload", 31536000, true)]
    [InlineData("max-age=31536000; max-age=0; includeSubDomains; preload", 31536000, false)]
    [InlineData("includeSubDomains; preload", null, false)]
    [InlineData("max-age=\"31536000; includeSubDomains; preload", null, false)]
    public async Task HstsHeaderIsReadAsBrowsersReadIt(string header, int? maxAge, bool valid) {
        var analysis = await Headers(("Strict-Transport-Security", header));
        Assert.Equal(maxAge, analysis.HstsMaxAge);
        Assert.Equal(valid, analysis.HstsPreloadEligible);
        Assert.Equal(valid, analysis.Assessments.Any(item => item.Code == HttpCodes.HstsPresent));
        Assert.Equal(!valid, analysis.Assessments.Any(item => item.Code == HttpCodes.HstsInvalid));
    }

    [Theory]
    [InlineData("script-src 'self' 'unsafe-inline'", true)]
    [InlineData("script-src 'nonce-abc' 'unsafe-inline'", false)]
    [InlineData("script-src 'nonce-abc' 'unsafe-eval'", true)]
    [InlineData("script-src 'nonce-' 'unsafe-inline'", true)]
    [InlineData("script-src 'sha1-YWJj' 'unsafe-inline'", true)]
    [InlineData("script-src 'sha256-YWJj' 'unsafe-inline'", false)]
    [InlineData("script-src 'strict-dynamic' 'unsafe-inline'", false)]
    [InlineData("style-src 'strict-dynamic' 'unsafe-inline'", true)]
    [InlineData("default-src 'strict-dynamic' 'unsafe-inline'", true)]
    [InlineData("default-src 'strict-dynamic' 'unsafe-inline'; style-src 'self'", false)]
    [InlineData("script-src 'unsafe-inline', default-src 'self'", false)]
    [InlineData("script-src 'unsafe-inline', frame-ancestors 'none'", true)]
    public async Task CspIsUnsafeOnlyWhenBrowsersRunTheCode(string policy, bool isUnsafe) {
        var analysis = await Headers(("Content-Security-Policy", policy));
        Assert.Equal(isUnsafe, analysis.CspUnsafeDirectives);
    }

    [Theory]
    [InlineData("credentialless", false)]
    [InlineData("require-corp; report-to=\"coep\"", false)]
    [InlineData("unsafe-none", true)]
    public async Task EmbedderPoliciesThatIsolateAreAccepted(string value, bool weak) {
        var analysis = await Headers(("Cross-Origin-Embedder-Policy", value));
        Assert.Equal(weak, analysis.Assessments.Any(item => item.Code == HttpCodes.COEPWeak));
    }

    [Fact]
    public async Task CookieCheckAtTheSameAddressIsNotARedirectLoop() {
        using var handler = new Site(request => {
            if (request.Headers.TryGetValues("Cookie", out _)) return Page();
            var response = new HttpResponseMessage(HttpStatusCode.Found);
            response.Headers.Location = request.RequestUri;
            response.Headers.TryAddWithoutValidation("Set-Cookie", "seen=1; path=/");
            return response;
        });
        using var client = new HttpClient(handler);
        var uri = new Uri("https://example.com/");
        using var response = await HttpRequestBoundary.SendAsync(client, uri, uri, HttpMethod.Get, new HttpRequestOptions(), 10,
            CancellationToken.None, cookies: new CookieContainer());
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
    }

    [Fact]
    public async Task UnusableProxyDoesNotLeadToADirectRequest() {
        var analysis = new HttpAnalysis();
        await analysis.AnalyzeUrl("http://127.0.0.1:9/", false, new InternalLogger(), requestOptions: new HttpRequestOptions { ProxyUrl = "http://[bad" });
        Assert.False(analysis.IsReachable);
        Assert.Contains("proxy cannot be used", analysis.FailureReason);
    }

    [Fact]
    public async Task AgentReadinessFollowsTheSiteToItsRealHost() {
        var analysis = new AgentReadinessAnalysis {
            HttpHandlerFactory = () => new Site(request => {
                if (request.RequestUri!.Host != "example.com") return Page("<html><title>Site</title></html>");
                var response = new HttpResponseMessage(HttpStatusCode.MovedPermanently);
                response.Headers.Location = new Uri("https://www.example.com/");
                return response;
            })
        };
        await analysis.AnalyzeAsync("example.com", options: new AgentReadinessOptions { RestrictEndpointProbesToOriginHost = true });
        Assert.Equal(200, analysis.MainPageStatusCode);
        Assert.Equal("https://www.example.com/", analysis.MainPageUrl);
        // This site answers every address with its start page, so it publishes none of these files.
        Assert.False(analysis.RobotsPresent);
        Assert.DoesNotContain(analysis.EndpointProbes, probe => probe.Present);
    }

    [Fact]
    public void RobotsRulesOfAGroupWithSeveralAgentsApply() {
        var rules = WebStaticScanAnalysis.ParseRobotsRules("User-agent: ExampleBot\nUser-agent: *\nDisallow: /private\n");
        Assert.False(rules.IsAllowed("/private/page"));
        Assert.True(rules.IsAllowed("/public"));
    }

    [Theory]
    [InlineData("User-agent: *\nDisallow:\n", false)]
    [InlineData("User-agent: Googlebot\nDisallow: /a\n", false)]
    [InlineData("User-agent: GPTBot\nDisallow: /\n", true)]
    public void OnlyRulesForAiBotsCountAsAiRules(string robots, bool expected) {
        var analysis = new RobotsTxtAnalysis();
        const System.Reflection.BindingFlags hidden = System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Instance;
        typeof(RobotsTxtAnalysis).GetProperty(nameof(RobotsTxtAnalysis.Robots))!.SetValue(analysis, RobotsTxtParser.Parse(robots));
        typeof(RobotsTxtAnalysis).GetMethod("DetectAiBots", hidden)!.Invoke(analysis, null);
        Assert.Equal(expected, analysis.HasAiBotRules);
    }

    [Fact]
    public async Task UrlHausIsNotAskedWithoutAKey() {
        var asked = new List<HttpRequestMessage>();
        using var client = new HttpClient(new Site(request => {
            asked.Add(request);
            return Page("{\"query_status\":\"no_results\"}", "application/json");
        }));
        var analysis = new ThreatIntelAnalysis(client);
        await analysis.Analyze("example.com", null, null, null, new InternalLogger());
        Assert.Empty(asked);
        Assert.Equal(ThreatIntelQueryState.NotQueried, analysis.Listings.Single(item => item.Source == ThreatIntelSource.UrlHaus).State);

        analysis.UrlHausAuthKey = "test-key";
        await analysis.Analyze("example.com", null, null, null, new InternalLogger());
        Assert.Equal("test-key", Assert.Single(Assert.Single(asked).Headers.GetValues("Auth-Key")));
        Assert.Equal(ThreatIntelQueryState.Clean, analysis.Listings.Single(item => item.Source == ThreatIntelSource.UrlHaus).State);
    }

    [Fact]
    public async Task SecurityTxtTimeoutIsReportedAndDoesNotThrow() {
        var analysis = new SecurityTXTAnalysis { HttpHandlerFactory = () => new Site(_ => throw new TaskCanceledException("timed out")) };
        await analysis.AnalyzeSecurityTxtRecord("timeout.example", new InternalLogger());
        Assert.False(analysis.RecordPresent);
        Assert.Contains(analysis.Assessments, item => item.Code == SecurityTxtCodes.DownloadTimeout);
    }

    [Fact]
    public async Task SecurityTxtMayBeValidForMoreThanAYear() {
        string text = $"Contact: mailto:security@example.com\nExpires: {DateTime.UtcNow.AddYears(2):yyyy-MM-ddTHH:mm:ssZ}\n";
        var analysis = new SecurityTXTAnalysis { HttpHandlerFactory = () => new Site(_ => Page(text, "text/plain")) };
        await analysis.AnalyzeSecurityTxtRecord("long.example", new InternalLogger());
        Assert.True(analysis.RecordValid);
        Assert.Contains(analysis.Assessments, item => item.Code == SecurityTxtCodes.ExpiresTooFarFuture);
    }

    [Fact]
    public async Task CancelledPortCheckIsNotAClosedPort() {
        using var cancellation = new CancellationTokenSource();
        cancellation.Cancel();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
            new PortAvailabilityAnalysis().AnalyzeServer("127.0.0.1", 9, new InternalLogger(), cancellation.Token));
    }

    [Theory]
    [InlineData("inet6num:       2001:db8::/32", "2001:db8::/32")]
    [InlineData("route6:         2001:db8::/48", "2001:db8::/48")]
    [InlineData("inetnum:        192.0.2.0 - 192.0.2.255", "192.0.2.0 - 192.0.2.255")]
    public async Task IpWhoisReadsWholeRanges(string line, string expected) {
        var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        int port = ((IPEndPoint)listener.LocalEndpoint).Port;
        Task server = Task.Run(async () => {
            using var client = await listener.AcceptTcpClientAsync();
            using var stream = client.GetStream();
            using var reader = new System.IO.StreamReader(stream);
            await reader.ReadLineAsync();
            byte[] reply = System.Text.Encoding.ASCII.GetBytes(line + "\norigin: AS64500\n");
            await stream.WriteAsync(reply, 0, reply.Length);
        });
        try {
            var analysis = new WhoisAnalysis();
            var servers = (List<string>)typeof(WhoisAnalysis).GetField("IpWhoisServers",
                System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Instance)!.GetValue(analysis)!;
            servers.Clear();
            servers.Add($"127.0.0.1:{port}");
            var (allocation, asn) = await analysis.QueryIpWhois("192.0.2.1");
            Assert.Equal(expected, allocation);
            Assert.Equal("AS64500", asn);
        } finally {
            listener.Stop();
            await server;
        }
    }

    [Fact]
    public async Task FirstHstsHeaderCountsWithoutTheHstsCheckToo() {
        var analysis = new HttpAnalysis {
            HttpHandlerFactory = () => new Site(_ => {
                var response = Page();
                response.Headers.TryAddWithoutValidation("Strict-Transport-Security", new[] { "max-age=31536000", "max-age=0" });
                return response;
            })
        };
        await analysis.AnalyzeUrl("https://example.com/", false, new InternalLogger(), collectHeaders: true);
        Assert.Equal(31536000, analysis.HstsMaxAge);
    }

    [Theory]
    [InlineData("require-corp", true)]
    [InlineData("require-corp; report-to=\"endpoint\"", true)]
    [InlineData("require-corp; report-to=", false)]
    [InlineData("unsafe-none", false)]
    public void EmbedderPolicyCountsOnlyWhenBrowsersCanParseIt(string header, bool isolates) {
        const System.Reflection.BindingFlags hidden = System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Static;
        Assert.Equal(isolates, typeof(HttpAnalysis).GetMethod("IsolatesEmbedder", hidden)!.Invoke(null, new object[] { header }));
    }

    [Fact]
    public async Task SecurityTxtFoundAtTheSecondAddressMakesUpForATimeout() {
        string text = $"Contact: mailto:security@example.com\nExpires: {DateTime.UtcNow.AddMonths(2):yyyy-MM-ddTHH:mm:ssZ}\n";
        var analysis = new SecurityTXTAnalysis {
            HttpHandlerFactory = () => new Site(request => request.RequestUri!.Scheme == "https" ? throw new TaskCanceledException("timed out") : Page(text, "text/plain"))
        };
        await analysis.AnalyzeSecurityTxtRecord("fallback.example", new InternalLogger());
        Assert.True(analysis.RecordPresent);
        Assert.DoesNotContain(analysis.Assessments, item => item.Code == SecurityTxtCodes.DownloadTimeout);
    }

    [Fact]
    public void ServiceKeysCanBeRemovedAndAreNotWrittenWithResults() {
        using var health = new DomainHealthCheck { UrlHausAuthKey = "secret-value" };
        Assert.Equal("secret-value", health.ThreatIntelAnalysis.UrlHausAuthKey);
        Assert.DoesNotContain("secret-value", System.Text.Json.JsonSerializer.Serialize(health.ThreatIntelAnalysis, DomainDetective.Helpers.JsonOptions.Default));
        Assert.DoesNotContain("secret-value", System.Text.Json.JsonSerializer.Serialize(
            new TyposquattingEnrichmentOptions { UrlHausAuthKey = "secret-value", VirusTotalApiKey = "secret-value" }, DomainDetective.Helpers.JsonOptions.Default));
        var snakeCase = new System.Text.Json.JsonSerializerOptions(DomainDetective.Helpers.JsonOptions.Default) { PropertyNamingPolicy = System.Text.Json.JsonNamingPolicy.SnakeCaseLower };
        Assert.DoesNotContain("secret-value", System.Text.Json.JsonSerializer.Serialize(health.ThreatIntelAnalysis, snakeCase));
        using var limited = health.FilterAnalyses(new[] { HealthCheckType.TYPOSQUATTING });
        // A copy carries results, not keys. Without a threat analysis the setting still works.
        Assert.Null(limited.UrlHausAuthKey);
        limited.UrlHausAuthKey = "secret-value";
        Assert.Equal("secret-value", limited.UrlHausAuthKey);
        health.ThreatIntelAnalysis.UrlHausAuthKey = "newer";
        Assert.Equal("newer", health.UrlHausAuthKey);
        health.UrlHausAuthKey = null;
        Assert.Null(health.ThreatIntelAnalysis.UrlHausAuthKey);
    }

    // Sends its headers and then nothing.
    private sealed class StalledContent : HttpContent {
        private sealed class StalledStream : System.IO.MemoryStream {
            public override Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken) => new TaskCompletionSource<int>().Task;
#if !NET472
            public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default) => new(new TaskCompletionSource<int>().Task);
#endif
        }
        protected override Task<System.IO.Stream> CreateContentReadStreamAsync() => Task.FromResult<System.IO.Stream>(new StalledStream());
        protected override Task SerializeToStreamAsync(System.IO.Stream stream, TransportContext? context) => new TaskCompletionSource<int>().Task;
        protected override bool TryComputeLength(out long length) { length = 0; return false; }
    }

    [Fact]
    public async Task AgentReadinessStopsWaitingForAStalledPage() {
        var analysis = new AgentReadinessAnalysis { HttpHandlerFactory = () => new Site(_ => new HttpResponseMessage(HttpStatusCode.OK) { Content = new StalledContent() }) };
        Task scan = analysis.AnalyzeAsync("example.com", new InternalLogger(), new AgentReadinessOptions { Timeout = TimeSpan.FromMilliseconds(100) });
        Assert.Same(scan, await Task.WhenAny(scan, Task.Delay(TimeSpan.FromSeconds(30))));
        await scan;
    }
}
