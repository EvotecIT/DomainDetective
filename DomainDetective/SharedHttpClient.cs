using System;
using System.IO;
using System.Net.Http;
using System.Threading;
using System.Threading.Tasks;

namespace DomainDetective;

/// <summary>
/// Provides a single static <see cref="HttpClient"/> instance for the process.
/// </summary>
public sealed partial class SharedHttpClient : IHttpClientFactory
{
    /// <summary>
    /// Gets the shared <see cref="HttpClient"/> instance.
    /// </summary>
    public static readonly HttpClient Instance;

    /// <summary>Names the tool to the sites it visits. Many sites refuse requests that name no client.</summary>
    internal const string UserAgent = "DomainDetective/1.0 (+https://github.com/EvotecIT/DomainDetective)";

    // Leaves room for the certificate logs of large domains; an endless reply must not use up the memory.
    private const int MaxResponseBytes = 128 * 1024 * 1024;

    static SharedHttpClient()
    {
        NetFrameworkTls.EnsureEnabled();
        Instance = new HttpClient { MaxResponseContentBufferSize = MaxResponseBytes };
        Instance.DefaultRequestHeaders.UserAgent.ParseAdd(UserAgent);
        AppDomain.CurrentDomain.ProcessExit += (_, _) => Instance.Dispose();
    }

    /// <inheritdoc/>
    public HttpClient CreateClient() => Instance;

    /// <summary>
    /// Retrieves content with retry logic for transient network errors.
    /// </summary>
    /// <param name="url">Request URL.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <param name="attempts">Maximum retry attempts.</param>
    /// <returns>Downloaded string content.</returns>
    public static async Task<string> GetStringWithRetryAsync(
        string url,
        CancellationToken ct,
        int attempts = 3)
    {
        Exception? last = null;

        for (var i = 0; i < attempts; i++)
        {
            try
            {
                using var response = await Instance.GetAsync(url, ct).ConfigureAwait(false);
                response.EnsureSuccessStatusCode();
                return await response.Content.ReadAsStringAsync().ConfigureAwait(false);
            }
            catch (Exception ex) when (ex is HttpRequestException || ex is IOException)
            {
                last = ex;
                if (i < attempts - 1)
                {
                    await Task.Delay(1000, ct).ConfigureAwait(false);
                }
            }
        }

        throw last!;
    }
}
