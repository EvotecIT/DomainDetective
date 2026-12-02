using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Text;
using System.Threading;
using System.Threading.Tasks;

namespace DomainDetective.Tests;

/// <summary>Bootstrap routing, response caching and throttling of <see cref="RdapClient"/>, against a stub HTTP server.</summary>
public class TestRdapClientPoliteness {
    private const string Ipv4Bootstrap = """
        { "services": [
            [ [ "192.0.0.0/8" ], [ "http://rdap.example-rir-a.net/rdap/", "https://rdap.example-rir-a.net/rdap/" ] ],
            [ [ "192.0.2.0/24" ], [ "https://rdap.example-rir-b.net/" ] ]
        ] }
        """;

    private const string NetworkJson = """{ "startAddress": "192.0.2.0", "endAddress": "192.0.2.255", "name": "EXAMPLE" }""";

    private static HttpResponseMessage Json(string body) => new(HttpStatusCode.OK) { Content = new StringContent(body, Encoding.UTF8, "application/rdap+json") };

    private static RdapBootstrap Bootstrap() {
        var bootstrap = new RdapBootstrap();
        bootstrap.Load(RdapBootstrapRegistry.Ipv4, Ipv4Bootstrap);
        bootstrap.Load(RdapBootstrapRegistry.Asn, """{ "services": [ [ [ "64496-64511", "65551" ], [ "https://rdap.example-rir-c.net/" ] ] ] }""");
        bootstrap.Load(RdapBootstrapRegistry.Dns, """{ "services": [ [ [ "uk" ], [ "https://rdap.uk.example/" ] ], [ [ "co.uk" ], [ "https://rdap.co-uk.example/" ] ] ] }""");
        return bootstrap;
    }

    private static RdapClient Client(HttpMessageHandler handler, IRdapCache? cache = null, RdapRateLimiter? limiter = null) => new(new RdapClientOptions {
        HttpClient = new HttpClient(handler),
        Bootstrap = Bootstrap(),
        Cache = cache ?? new RdapMemoryCache(),
        RateLimiter = limiter ?? new RdapRateLimiter(minimumInterval: TimeSpan.Zero)
    });

    [Theory]
    [InlineData(RdapBootstrapRegistry.Ipv4, "192.0.2.10", "https://rdap.example-rir-b.net/")]
    [InlineData(RdapBootstrapRegistry.Ipv4, "192.0.3.10", "https://rdap.example-rir-a.net/rdap/")]
    [InlineData(RdapBootstrapRegistry.Ipv4, "203.0.113.1", null)]
    [InlineData(RdapBootstrapRegistry.Asn, "AS64500", "https://rdap.example-rir-c.net/")]
    [InlineData(RdapBootstrapRegistry.Asn, "65551", "https://rdap.example-rir-c.net/")]
    [InlineData(RdapBootstrapRegistry.Asn, "64512", null)]
    [InlineData(RdapBootstrapRegistry.Dns, "shop.example.co.uk", "https://rdap.co-uk.example/")]
    [InlineData(RdapBootstrapRegistry.Dns, "example.uk", "https://rdap.uk.example/")]
    public void BootstrapPicksTheMostSpecificHttpsService(RdapBootstrapRegistry registry, string key, string? expected) {
        Assert.Equal(expected, Bootstrap().FindServiceUrl(registry, key));
    }

    [Fact]
    public async Task LookupsGoToTheBootstrapRegistryAndFallBackToTheBaseUrl() {
        var requested = new List<string>();
        var handler = new HttpStubMessageHandler((request, _) => {
            requested.Add(request.RequestUri!.ToString());
            return Json(NetworkJson.Replace("192.0.2.", "203.0.113."));
        });
        var client = new RdapClient(new RdapClientOptions {
            HttpClient = new HttpClient(handler), Bootstrap = Bootstrap(), Cache = null,
            RateLimiter = new RdapRateLimiter(minimumInterval: TimeSpan.Zero)
        });

        await client.QueryIpAsync("192.0.2.10");
        await client.QueryIpAsync("203.0.113.1");

        Assert.Equal(new[] { "https://rdap.example-rir-b.net/ip/192.0.2.10", "https://rdap.org/ip/203.0.113.1" }, requested);
    }

    [Fact]
    public async Task AnAddressIsAnsweredFromTheCacheUntilItExpiresButNeighboursAreAskedAgain() {
        int requests = 0;
        var handler = new HttpStubMessageHandler((_, _) => {
            Interlocked.Increment(ref requests);
            return Json(NetworkJson);
        });
        var cache = new RdapMemoryCache();
        RdapClient client = Client(handler, cache);

        RdapIpNetwork? first = await client.QueryIpAsync("192.0.2.10");
        RdapIpNetwork? again = await client.QueryIpAsync("192.0.2.10");
        Assert.Equal(("EXAMPLE", "EXAMPLE"), (first!.Name, again!.Name));
        Assert.Equal(1, requests);

        // Another address in the same network may sit in a block reassigned to someone else, so the registry is asked.
        await client.QueryIpAsync("192.0.2.200");
        Assert.Equal(2, requests);

        // A snapshot persisted by the caller and loaded later is reused while fresh and refetched once older than the TTL.
        var restored = new RdapMemoryCache();
        restored.Import(cache.Export());
        await Client(handler, restored).QueryIpAsync("192.0.2.10");
        Assert.Equal(2, requests);

        var stale = new RdapMemoryCache();
        stale.Import(cache.Export().Select(e => new RdapCacheEntry { Kind = e.Kind, Key = e.Key, Json = e.Json, RetrievedUtc = DateTimeOffset.UtcNow.AddDays(-31) }));
        await Client(handler, stale).QueryIpAsync("192.0.2.10");
        Assert.Equal(3, requests);
    }

    [Fact]
    public async Task AutonomousSystemResponsesAreCachedByNumber() {
        int requests = 0;
        var handler = new HttpStubMessageHandler((request, _) => {
            Interlocked.Increment(ref requests);
            Assert.Equal("https://rdap.example-rir-c.net/autnum/64500", request.RequestUri!.ToString());
            return Json("""{ "handle": "AS64500", "startAutnum": 64500, "endAutnum": 64500, "name": "EXAMPLE-AS" }""");
        });
        RdapClient client = Client(handler);

        await client.QueryAutnumAsync("AS64500");
        RdapAutnum? again = await client.QueryAutnumAsync("64500");

        Assert.Equal("EXAMPLE-AS", again!.Name);
        Assert.Equal(1, requests);
    }

    [Fact]
    public async Task A429WithRetryAfterIsRetriedAndALongerWaitFailsWithoutRetrying() {
        int calls = 0;
        var handler = new HttpStubMessageHandler((_, _) => {
            if (Interlocked.Increment(ref calls) == 1) {
                var throttled = new HttpResponseMessage((HttpStatusCode)429);
                throttled.Headers.RetryAfter = new System.Net.Http.Headers.RetryConditionHeaderValue(TimeSpan.Zero);
                return throttled;
            }
            return Json(NetworkJson);
        });

        RdapIpNetwork? network = await Client(handler).QueryIpAsync("192.0.2.1");
        Assert.Equal("EXAMPLE", network!.Name);
        Assert.Equal(2, calls);

        int slowCalls = 0;
        var slow = new HttpStubMessageHandler((_, _) => {
            Interlocked.Increment(ref slowCalls);
            var throttled = new HttpResponseMessage((HttpStatusCode)429);
            throttled.Headers.RetryAfter = new System.Net.Http.Headers.RetryConditionHeaderValue(TimeSpan.FromMinutes(10));
            return throttled;
        });
        RdapClient slowClient = Client(slow, cache: new RdapMemoryCache());
        var error = await Assert.ThrowsAsync<HttpRequestException>(() => slowClient.QueryIpAsync("192.0.2.1"));
        Assert.Contains("throttled", error.Message);
        Assert.Equal(1, slowCalls);

        // The registry's pause outlives the failed request: the next lookup to that host is not sent at all.
        await Assert.ThrowsAsync<HttpRequestException>(() => slowClient.QueryIpAsync("192.0.2.2"));
        Assert.Equal(1, slowCalls);
    }

    [Fact]
    public async Task ARequestAlreadyWaitingForItsTurnStillHonoursAPauseRecordedMeanwhile() {
        var handler = new SlowThrottleHandler();
        var client = new RdapClient(new RdapClientOptions {
            HttpClient = new HttpClient(handler), Bootstrap = Bootstrap(), Cache = null,
            RateLimiter = new RdapRateLimiter(maxConcurrencyPerHost: 2, minimumInterval: TimeSpan.FromMilliseconds(300))
        });

        // The second lookup reserves its start 300 ms out; the first one's 429 arrives 150 ms in, while it waits.
        await Task.WhenAll(client.QueryIpAsync("192.0.2.1"), client.QueryIpAsync("192.0.2.2"));

        DateTimeOffset[] times = handler.Sent.ToArray();
        Assert.Equal(3, times.Length);
        TimeSpan first = times[1] - times[0], second = times[2] - times[0];
        Assert.True(first >= TimeSpan.FromMilliseconds(950), $"first request after the 429 was sent {first.TotalMilliseconds:0} ms after it");
        Assert.True(second - first >= TimeSpan.FromMilliseconds(250), $"requests after the pause were {(second - first).TotalMilliseconds:0} ms apart");
    }

    /// <summary>Answers the first request with a 429 (Retry-After 1 s) after 150 ms and every later one at once.</summary>
    private sealed class SlowThrottleHandler : HttpMessageHandler {
        private int _calls;

        public ConcurrentQueue<DateTimeOffset> Sent { get; } = new();

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) {
            Sent.Enqueue(DateTimeOffset.UtcNow);
            if (Interlocked.Increment(ref _calls) > 1) {
                return Json(NetworkJson);
            }
            await Task.Delay(150, cancellationToken).ConfigureAwait(false);
            var throttled = new HttpResponseMessage((HttpStatusCode)429);
            throttled.Headers.RetryAfter = new System.Net.Http.Headers.RetryConditionHeaderValue(TimeSpan.FromSeconds(1));
            return throttled;
        }
    }

    [Fact]
    public async Task RequestsToOneRegistryNeverExceedTheConcurrencyLimit() {
        var handler = new ConcurrencyHandler();
        var noCache = new RdapClient(new RdapClientOptions {
            HttpClient = new HttpClient(handler), Bootstrap = Bootstrap(), Cache = null,
            RateLimiter = new RdapRateLimiter(maxConcurrencyPerHost: 2, minimumInterval: TimeSpan.Zero)
        });

        await Task.WhenAll(Enumerable.Range(1, 8).Select(i => noCache.QueryIpAsync("192.0.2." + i)));

        Assert.Equal(8, handler.Requests);
        Assert.Equal(2, handler.MaxInFlight);
    }

    private sealed class ConcurrencyHandler : HttpMessageHandler {
        private int _inFlight;
        private int _max;
        private int _requests;

        public int MaxInFlight => _max;

        public int Requests => _requests;

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) {
            Interlocked.Increment(ref _requests);
            int now = Interlocked.Increment(ref _inFlight);
            int seen;
            while (now > (seen = _max) && Interlocked.CompareExchange(ref _max, now, seen) != seen) {
            }
            await Task.Delay(30, cancellationToken).ConfigureAwait(false);
            Interlocked.Decrement(ref _inFlight);
            return Json(NetworkJson);
        }
    }
}
