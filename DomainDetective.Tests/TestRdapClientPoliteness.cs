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
        var clock = new ManualClock();
        DateTimeOffset start = clock.UtcNow;
        var handler = new GatedThrottleHandler(clock);
        var client = new RdapClient(new RdapClientOptions {
            HttpClient = new HttpClient(handler), Bootstrap = Bootstrap(), Cache = null,
            RateLimiter = new RdapRateLimiter(clock, maxConcurrencyPerHost: 2, minimumInterval: TimeSpan.FromMilliseconds(300))
        });

        // One lookup goes out at once; the other reserves its start 300 ms out and waits for it.
        Task lookups = Task.WhenAll(client.QueryIpAsync("192.0.2.1"), client.QueryIpAsync("192.0.2.2"));
        await Within(handler.FirstSent);
        await Within(clock.WhenWaiting(1));

        // 150 ms in, while the other lookup waits, the first one is throttled with Retry-After 1 s and waits for its retry.
        clock.Advance(TimeSpan.FromMilliseconds(150));
        handler.AnswerFirst();
        await Within(clock.WhenWaiting(2));

        // The waiting lookup's reserved start comes before the pause ends, so it takes a new start after the pause.
        clock.Advance(TimeSpan.FromMilliseconds(150));
        await Within(clock.WhenWaiting(2));
        Assert.Equal(1, handler.Requests);

        // The pause ends: the retry goes first, then the other lookup one interval later.
        clock.Advance(TimeSpan.FromMilliseconds(850));
        await Within(handler.SecondSent);
        clock.Advance(TimeSpan.FromMilliseconds(300));
        await Within(lookups);

        Assert.Equal(new[] { 0, 1150, 1450 }, handler.Sent.Select(t => (int)(t - start).TotalMilliseconds).ToArray());
    }

    [Fact]
    public async Task RequestsToOneRegistryNeverExceedTheConcurrencyLimit() {
        var handler = new ConcurrencyHandler();
        var noCache = new RdapClient(new RdapClientOptions {
            HttpClient = new HttpClient(handler), Bootstrap = Bootstrap(), Cache = null,
            RateLimiter = new RdapRateLimiter(maxConcurrencyPerHost: 2, minimumInterval: TimeSpan.Zero)
        });

        Task lookups = Task.WhenAll(Enumerable.Range(1, 8).Select(i => noCache.QueryIpAsync("192.0.2." + i)));

        // Two requests are held in flight; the other six must stay queued behind them until they are answered.
        await Within(handler.BothInFlight);
        await Task.Delay(100);
        Assert.Equal(2, handler.Requests);
        handler.Release();
        await Within(lookups);

        Assert.Equal(8, handler.Requests);
        Assert.Equal(2, handler.MaxInFlight);
    }

    /// <summary>Fails the test instead of hanging when the limiter never gets to the expected point.</summary>
    private static async Task Within(Task task) {
        if (await Task.WhenAny(task, Task.Delay(TimeSpan.FromSeconds(10))).ConfigureAwait(false) != task) {
            throw new TimeoutException("The RDAP limiter did not reach the expected point.");
        }
        await task.ConfigureAwait(false);
    }

    /// <summary>A clock that only moves when the test advances it, completing the delays that fall due.</summary>
    private sealed class ManualClock : RdapClock {
        private readonly object _sync = new();
        private readonly List<(DateTimeOffset Due, TaskCompletionSource<bool> Done)> _delays = new();
        private readonly List<(int Count, TaskCompletionSource<bool> Done)> _watchers = new();
        private DateTimeOffset _now = new(2026, 1, 1, 0, 0, 0, TimeSpan.Zero);

        internal override DateTimeOffset UtcNow {
            get { lock (_sync) { return _now; } }
        }

        internal override Task Delay(TimeSpan delay, CancellationToken cancellationToken) {
            var done = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
            lock (_sync) {
                _delays.Add((_now + delay, done));
                Notify();
            }
            return done.Task;
        }

        /// <summary>Completes once exactly <paramref name="count"/> delays are pending.</summary>
        internal Task WhenWaiting(int count) {
            var done = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
            lock (_sync) {
                _watchers.Add((count, done));
                Notify();
            }
            return done.Task;
        }

        internal void Advance(TimeSpan by) {
            var due = new List<TaskCompletionSource<bool>>();
            lock (_sync) {
                _now += by;
                foreach (var delay in _delays.Where(d => d.Due <= _now).ToList()) {
                    _delays.Remove(delay);
                    due.Add(delay.Done);
                }
            }
            foreach (var done in due) done.SetResult(true);
        }

        private void Notify() {
            foreach (var watcher in _watchers.Where(w => w.Count == _delays.Count).ToList()) {
                _watchers.Remove(watcher);
                watcher.Done.SetResult(true);
            }
        }
    }

    /// <summary>Holds the first request until the test answers it with a 429 (Retry-After 1 s); answers later ones at once.</summary>
    private sealed class GatedThrottleHandler : HttpMessageHandler {
        private readonly ManualClock _clock;
        private readonly TaskCompletionSource<bool> _firstSent = new(TaskCreationOptions.RunContinuationsAsynchronously);
        private readonly TaskCompletionSource<bool> _answerFirst = new(TaskCreationOptions.RunContinuationsAsynchronously);
        private readonly TaskCompletionSource<bool> _secondSent = new(TaskCreationOptions.RunContinuationsAsynchronously);
        private readonly ConcurrentQueue<DateTimeOffset> _sent = new();
        private int _calls;

        internal GatedThrottleHandler(ManualClock clock) => _clock = clock;

        internal Task FirstSent => _firstSent.Task;

        internal int Requests => Volatile.Read(ref _calls);

        internal IEnumerable<DateTimeOffset> Sent => _sent;

        internal Task SecondSent => _secondSent.Task;

        internal void AnswerFirst() => _answerFirst.SetResult(true);

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) {
            int calls = Interlocked.Increment(ref _calls);
            _sent.Enqueue(_clock.UtcNow);
            if (calls > 1) {
                if (calls == 2) _secondSent.SetResult(true);
                return Json(NetworkJson);
            }
            _firstSent.SetResult(true);
            await _answerFirst.Task.ConfigureAwait(false);
            var throttled = new HttpResponseMessage((HttpStatusCode)429);
            throttled.Headers.RetryAfter = new System.Net.Http.Headers.RetryConditionHeaderValue(TimeSpan.FromSeconds(1));
            return throttled;
        }
    }

    /// <summary>Holds every request until <see cref="Release"/> and records how many were in flight at once.</summary>
    private sealed class ConcurrencyHandler : HttpMessageHandler {
        private readonly TaskCompletionSource<bool> _bothInFlight = new(TaskCreationOptions.RunContinuationsAsynchronously);
        private readonly TaskCompletionSource<bool> _release = new(TaskCreationOptions.RunContinuationsAsynchronously);
        private int _inFlight;
        private int _max;
        private int _requests;

        public int MaxInFlight => _max;

        public int Requests => _requests;

        public Task BothInFlight => _bothInFlight.Task;

        public void Release() => _release.SetResult(true);

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) {
            Interlocked.Increment(ref _requests);
            int now = Interlocked.Increment(ref _inFlight);
            int seen;
            while (now > (seen = _max) && Interlocked.CompareExchange(ref _max, now, seen) != seen) {
            }
            if (now >= 2) _bothInFlight.TrySetResult(true);
            await _release.Task.ConfigureAwait(false);
            Interlocked.Decrement(ref _inFlight);
            return Json(NetworkJson);
        }
    }
}
