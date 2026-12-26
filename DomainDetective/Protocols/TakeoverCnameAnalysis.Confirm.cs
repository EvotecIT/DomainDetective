using System;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Net.Sockets;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using DomainDetective.Helpers;
using DomainDetective.Network;
using DomainDetective.Security;

namespace DomainDetective;

/// <summary>Whether somebody uses the target of a CNAME at a provider where anyone can claim a free name.</summary>
public enum TakeoverStatus {
    /// <summary>There is no such CNAME, or the target was not checked.</summary>
    NotChecked,
    /// <summary>The target exists and the provider serves it.</summary>
    InUse,
    /// <summary>The target does not exist, or the provider says that nothing is set up for the name.</summary>
    Unclaimed,
    /// <summary>The answers do not tell.</summary>
    Unknown
}

public partial class TakeoverCnameAnalysis {
    private const int MaxPageBytes = 256 * 1024;
    private const int MaxRedirects = 3;
    private static readonly TimeSpan PageTimeout = TimeSpan.FromSeconds(10);

    // A name that does not exist can be registered at these providers.
    private static readonly string[] ClaimableWhenMissing = {
        "azurewebsites.net", "cloudapp.net", "cloudapp.azure.com", "trafficmanager.net", "blob.core.windows.net",
        "azure-api.net", "azurecontainer.io", "elasticbeanstalk.com"
    };

    // These answer for every name, and say so on the page when nothing is set up for it. Source: github.com/EdOverflow/can-i-take-over-xyz
    private static readonly (string Suffix, string[] Texts)[] UnclaimedPages = {
        ("amazonaws.com", new[] { "NoSuchBucket", "The specified bucket does not exist" }),
        ("bitbucket.io", new[] { "Repository not found" }),
        ("ghost.io", new[] { "Site unavailable.", "Failed to resolve DNS path for this host" }),
        ("github.io", new[] { "There isn't a GitHub Pages site here." }),
        ("helpscoutdocs.com", new[] { "No settings were found for this company:" }),
        ("herokuapp.com", new[] { "No such app" }),
        ("herokudns.com", new[] { "No such app" }),
        ("pantheonsite.io", new[] { "404 - Unknown site", "404 error unknown site!" }),
        ("readthedocs.io", new[] { "The link you have followed or the URL that you entered does not exist.", "Project not found" }),
        ("surge.sh", new[] { "project not found" })
    };

    private static readonly Lazy<HttpClient> PageClient = new(() => {
        NetFrameworkTls.EnsureEnabled();
#if NET8_0_OR_GREATER
        var client = new HttpClient(new SocketsHttpHandler { AllowAutoRedirect = false, UseCookies = false, ConnectCallback = ConnectAsync });
#else
        var client = new HttpClient(new HttpClientHandler { AllowAutoRedirect = false, UseCookies = false });
#endif
        client.DefaultRequestHeaders.UserAgent.ParseAdd(SharedHttpClient.Instance.DefaultRequestHeaders.UserAgent.ToString());
        return client;
    });

#if NET8_0_OR_GREATER
    /// <summary>Connects only to public addresses. The name can resolve to another address than when it was checked.</summary>
    internal static async ValueTask<Stream> ConnectAsync(SocketsHttpConnectionContext context, CancellationToken token) {
        IPAddress[] addresses = await Dns.GetHostAddressesAsync(context.DnsEndPoint.Host, token).ConfigureAwait(false);
        // The proxy of the user is often a private one. It is another host, or gets a CONNECT request of its own.
        if (context.InitialRequestMessage.Method != HttpMethod.Connect && string.Equals(context.DnsEndPoint.Host, context.InitialRequestMessage.RequestUri?.IdnHost, StringComparison.OrdinalIgnoreCase)) {
            addresses = addresses.Where(PublicNetworkTargetValidator.IsPublicAddress).ToArray();
        }
        if (addresses.Length == 0) {
            throw new HttpRequestException($"{context.DnsEndPoint.Host} has no public address.");
        }
        var socket = new Socket(SocketType.Stream, ProtocolType.Tcp) { NoDelay = true };
        try {
            await socket.ConnectAsync(addresses, context.DnsEndPoint.Port, token).ConfigureAwait(false);
            return new NetworkStream(socket, ownsSocket: true);
        } catch {
            socket.Dispose();
            throw;
        }
    }
#endif

    /// <summary>Whether somebody uses the target. Nothing is ever claimed at the provider to find out.</summary>
    public TakeoverStatus Status { get; private set; }
    /// <summary>What <see cref="Status"/> is based on.</summary>
    public string? Evidence { get; private set; }

    internal Func<string, CancellationToken, Task<HostDnsStateResult>>? ResolveHostOverride { get; set; }
    internal Func<Uri, CancellationToken, Task<(int Status, Uri? Redirect, string Body)?>>? ReadPageOverride { get; set; }

    private async Task ConfirmAsync(string domainName, CancellationToken ct) {
        if (QueryDnsOverride != null && ResolveHostOverride == null) {
            return;
        }
        HostDnsStateResult host = ResolveHostOverride != null
            ? await ResolveHostOverride(domainName, ct).ConfigureAwait(false)
            : await new HostDnsStateResolver { DnsConfiguration = DnsConfiguration }.ResolveAsync(domainName, ct).ConfigureAwait(false);
        string target = MatchProviderSuffix(host.FinalTarget) != null ? host.FinalTarget : Target!;
        bool Under(string suffix) => DomainHelper.IsDomainOrSubdomainOf(target, suffix);

        Status = TakeoverStatus.Unknown;
        if (host.State == HostDnsState.DanglingCname) {
            // The missing name counts, not an alias at a provider on the way to it: that one exists.
            string missing = host.FinalTarget;
            bool claimable = ClaimableWhenMissing.Any(suffix => DomainHelper.IsDomainOrSubdomainOf(missing, suffix));
            Status = claimable ? TakeoverStatus.Unclaimed : TakeoverStatus.Unknown;
            Evidence = claimable ? $"{missing} does not exist, and the provider lets anyone create it" : $"{missing} does not exist";
            return;
        }
        if (host.State is not (HostDnsState.Resolves or HostDnsState.ResolvesMixed or HostDnsState.ResolvesInternalOnly)) {
            Evidence = HostDnsStateCodes.GetDescription(host.State);
            return;
        }
        if (host.State != HostDnsState.ResolvesInternalOnly && ClaimableWhenMissing.Any(Under)) {
            Status = TakeoverStatus.InUse;
            Evidence = $"{target} exists";
            return;
        }
        string[]? texts = UnclaimedPages.FirstOrDefault(provider => Under(provider.Suffix)).Texts;
        // Other Amazon services do not have a page that tells.
        if (texts == null && !ClaimableWhenMissing.Any(Under) || Under("amazonaws.com") && !target.Split('.').Any(label => label == "s3" || label.StartsWith("s3-", StringComparison.OrdinalIgnoreCase))) {
            return;
        }
        if (host.State != HostDnsState.Resolves) {
            // A page from the own network says nothing about the provider.
            Evidence = HostDnsStateCodes.GetDescription(host.State);
            return;
        }

        var reply = await ReadPageAsync(domainName, ct).ConfigureAwait(false);
        if (reply is not { } page) {
            Evidence = "The provider did not answer over HTTP";
        } else if (page.Status is >= 300 and < 400 or 429 or >= 500) {
            // An outage, a rate limit or a redirect does not show whether somebody owns the name.
            Evidence = $"The provider answered with status {page.Status}, which does not tell";
        } else if (texts!.FirstOrDefault(text => page.Body.IndexOf(text, StringComparison.OrdinalIgnoreCase) >= 0) is { } text) {
            Status = TakeoverStatus.Unclaimed;
            Evidence = $"the provider answers \"{text}\"";
        } else if (page.Status is >= 200 and < 300) {
            Status = TakeoverStatus.InUse;
            Evidence = "The provider serves a page for this name";
        } else if (page.Status == 403 && Under("amazonaws.com")) {
            // Amazon says so only for buckets that exist.
            Status = TakeoverStatus.InUse;
            Evidence = "The bucket exists and is not public";
        } else {
            Evidence = $"The provider answered with status {page.Status}, which does not tell";
        }
    }

    /// <summary>Reads the start page over HTTP and follows a few redirects on the same host, such as to HTTPS or to a language.</summary>
    private async Task<(int Status, Uri? Redirect, string Body)?> ReadPageAsync(string domainName, CancellationToken ct) {
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
        timeout.CancelAfter(PageTimeout);
        var read = ReadPageOverride ?? ReadPageAsync;
        try {
            var address = new Uri($"http://{domainName}/");
            var reply = await read(address, timeout.Token).ConfigureAwait(false);
            for (int hop = 0; hop < MaxRedirects && reply is { Redirect: { } redirect } && redirect.IsDefaultPort && redirect.Scheme is "http" or "https"
                && string.Equals(redirect.IdnHost, address.IdnHost, StringComparison.OrdinalIgnoreCase); hop++) {
                reply = await read(redirect, timeout.Token).ConfigureAwait(false);
            }
            return reply;
        } catch (OperationCanceledException) when (!ct.IsCancellationRequested) {
            return null;
        } catch (Exception error) when (error is HttpRequestException or IOException) {
            ct.ThrowIfCancellationRequested();
            return null;
        }
    }

    internal static async Task<(int Status, Uri? Redirect, string Body)?> ReadPageAsync(Uri address, CancellationToken ct) {
#if !NET8_0_OR_GREATER
        // The connection itself cannot be checked here, so the name is looked up right before it.
        if (await new PublicNetworkTargetValidator().ValidateAsync(address.IdnHost, ct).ConfigureAwait(false) is { IsAllowed: false } refused) {
            throw new HttpRequestException(refused.Error);
        }
#endif
        using var response = await PageClient.Value.GetAsync(address, HttpCompletionOption.ResponseHeadersRead, ct).ConfigureAwait(false);
        Uri? redirect = (int)response.StatusCode is >= 300 and < 400 && response.Headers.Location is { } location ? new Uri(address, location) : null;
        using Stream stream = await response.Content.ReadAsStreamAsync().ConfigureAwait(false);
        // Framework stream reads ignore the token; closing the response ends them.
        using var registration = ct.Register(response.Dispose);
        var buffer = new byte[MaxPageBytes];
        int length = 0;
        try {
            int read;
            while (length < buffer.Length && (read = await stream.ReadAsync(buffer, length, buffer.Length - length, ct).ConfigureAwait(false)) > 0) {
                length += read;
            }
        } catch (ObjectDisposedException) {
            throw new OperationCanceledException(ct);
        }
        return ((int)response.StatusCode, redirect, Encoding.UTF8.GetString(buffer, 0, length));
    }
}
