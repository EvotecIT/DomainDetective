namespace DomainDetective;

using System;
using System.Collections.Concurrent;
using System.Globalization;
using System.IO;
using System.Net;
using System.Net.Http;
using System.Threading;
using System.Threading.Tasks;

/// <summary>
/// Keeps RDAP traffic polite per server: caps concurrent requests to each host, spaces requests out, and honours
/// <c>429 Too Many Requests</c> and <c>503</c> responses with <c>Retry-After</c> by pausing every request to that host.
/// Regional registries throttle aggressive clients, so one limiter is shared by all clients by default.
/// </summary>
public sealed class RdapRateLimiter
{
    private readonly ConcurrentDictionary<string, HostState> _hosts = new(StringComparer.OrdinalIgnoreCase);

    /// <summary>Creates a limiter.</summary>
    /// <param name="maxConcurrencyPerHost">Requests allowed in flight to one host at a time.</param>
    /// <param name="minimumInterval">Minimum time between the starts of two requests to one host.</param>
    /// <param name="maxRetryAfter">Longest <c>Retry-After</c> the limiter waits for; longer requests fail at once.</param>
    /// <param name="maxAttempts">Attempts per request when the server keeps answering 429 or 503.</param>
    public RdapRateLimiter(int maxConcurrencyPerHost = 2, TimeSpan? minimumInterval = null, TimeSpan? maxRetryAfter = null, int maxAttempts = 3)
    {
        if (maxConcurrencyPerHost < 1)
        {
            throw new ArgumentOutOfRangeException(nameof(maxConcurrencyPerHost));
        }
        if (maxAttempts < 1)
        {
            throw new ArgumentOutOfRangeException(nameof(maxAttempts));
        }
        MaxConcurrencyPerHost = maxConcurrencyPerHost;
        MinimumInterval = minimumInterval ?? TimeSpan.FromMilliseconds(100);
        MaxRetryAfter = maxRetryAfter ?? TimeSpan.FromMinutes(1);
        MaxAttempts = maxAttempts;
    }

    /// <summary>Limiter shared by every <see cref="RdapClient"/> that does not supply its own.</summary>
    public static RdapRateLimiter Shared { get; } = new();

    /// <summary>Requests allowed in flight to one host at a time.</summary>
    public int MaxConcurrencyPerHost { get; }

    /// <summary>Minimum time between the starts of two requests to one host.</summary>
    public TimeSpan MinimumInterval { get; }

    /// <summary>Longest <c>Retry-After</c> honoured; a server asking for longer makes the request fail at once.</summary>
    public TimeSpan MaxRetryAfter { get; }

    /// <summary>Attempts per request when the server keeps answering 429 or 503.</summary>
    public int MaxAttempts { get; }

    /// <summary>
    /// Sends a GET request for <paramref name="url"/> within the host's limits and returns the body of the first
    /// successful response.
    /// </summary>
    /// <param name="client">HTTP client to send with.</param>
    /// <param name="url">Absolute request URL.</param>
    /// <param name="cancellationToken">Cancellation token.</param>
    /// <exception cref="HttpRequestException">The server returned an error, or kept throttling the request.</exception>
    public async Task<string> GetStringAsync(HttpClient client, string url, CancellationToken cancellationToken = default)
    {
        if (client == null)
        {
            throw new ArgumentNullException(nameof(client));
        }
        var uri = new Uri(url);
        HostState host = _hosts.GetOrAdd(uri.Host, _ => new HostState(MaxConcurrencyPerHost));

        for (int attempt = 1; ; attempt++)
        {
            await host.Slots.WaitAsync(cancellationToken).ConfigureAwait(false);
            TimeSpan? retryAfter;
            try
            {
                await host.WaitTurnAsync(uri.Host, MinimumInterval, MaxRetryAfter, cancellationToken).ConfigureAwait(false);
                HttpResponseMessage sent;
                try
                {
                    sent = await client.GetAsync(uri, cancellationToken).ConfigureAwait(false);
                }
                catch (Exception ex) when ((ex is HttpRequestException || ex is IOException) && attempt < MaxAttempts)
                {
                    // Connection failures get the same bounded retries as throttling, after a short pause.
                    host.PauseUntil(DateTimeOffset.UtcNow + TimeSpan.FromSeconds(attempt));
                    continue;
                }
                using HttpResponseMessage response = sent;
                if (response.StatusCode != (HttpStatusCode)429 && response.StatusCode != HttpStatusCode.ServiceUnavailable)
                {
                    response.EnsureSuccessStatusCode();
                    return await response.Content.ReadAsStringAsync().ConfigureAwait(false);
                }
                retryAfter = ReadRetryAfter(response) ?? TimeSpan.FromSeconds(attempt * 2);
                // Every request to the host honours the pause, including ones started after this request gives up.
                host.PauseUntil(DateTimeOffset.UtcNow + retryAfter.Value);
                if (retryAfter.Value > MaxRetryAfter || attempt >= MaxAttempts)
                {
                    throw Throttled(uri.Host, (int)response.StatusCode, retryAfter.Value);
                }
            }
            finally
            {
                host.Slots.Release();
            }
        }
    }

    private static HttpRequestException Throttled(string host, int? status, TimeSpan wait) =>
        new(string.Format(CultureInfo.InvariantCulture, "{0} throttled the RDAP request{1}; retry after {2:0} s.",
            host, status.HasValue ? " (" + status.Value.ToString(CultureInfo.InvariantCulture) + ")" : string.Empty, wait.TotalSeconds));

    private static TimeSpan? ReadRetryAfter(HttpResponseMessage response)
    {
        var header = response.Headers.RetryAfter;
        if (header == null)
        {
            return null;
        }
        if (header.Delta.HasValue)
        {
            return header.Delta.Value < TimeSpan.Zero ? TimeSpan.Zero : header.Delta.Value;
        }
        if (header.Date.HasValue)
        {
            TimeSpan wait = header.Date.Value - DateTimeOffset.UtcNow;
            return wait < TimeSpan.Zero ? TimeSpan.Zero : wait;
        }
        return null;
    }

    private sealed class HostState
    {
        private readonly object _sync = new();
        private DateTimeOffset _nextStart = DateTimeOffset.MinValue;
        private DateTimeOffset _pausedUntil = DateTimeOffset.MinValue;

        internal HostState(int slots) => Slots = new SemaphoreSlim(slots, slots);

        internal SemaphoreSlim Slots { get; }

        internal async Task WaitTurnAsync(string host, TimeSpan interval, TimeSpan maxPause, CancellationToken cancellationToken)
        {
            while (true)
            {
                TimeSpan wait;
                DateTimeOffset start;
                lock (_sync)
                {
                    DateTimeOffset now = DateTimeOffset.UtcNow;
                    if (_pausedUntil - now > maxPause)
                    {
                        throw Throttled(host, null, _pausedUntil - now);
                    }
                    // A pause moves _nextStart past its end, so a start reserved now is already after any pause.
                    start = _nextStart > now ? _nextStart : now;
                    _nextStart = start + interval;
                    wait = start - now;
                }
                if (wait > TimeSpan.Zero)
                {
                    await Task.Delay(wait, cancellationToken).ConfigureAwait(false);
                }
                lock (_sync)
                {
                    // A pause recorded while this request waited ends after its reserved start: take a new, spaced
                    // start after the pause instead of going out together with the other waiting requests.
                    if (_pausedUntil <= start)
                    {
                        return;
                    }
                }
            }
        }

        internal void PauseUntil(DateTimeOffset until)
        {
            lock (_sync)
            {
                if (until > _pausedUntil)
                {
                    _pausedUntil = until;
                }
                if (until > _nextStart)
                {
                    _nextStart = until;
                }
            }
        }
    }
}
