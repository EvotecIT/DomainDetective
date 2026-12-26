using DnsClientX;
using DomainDetective.Network;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;

namespace DomainDetective.Tests;

public class TestTakeoverCnameAnalysis
{
    private static TakeoverCnameAnalysis Create(string cname)
    {
        return new TakeoverCnameAnalysis
        {
            QueryDnsOverride = (name, type) =>
            {
                if (type == DnsRecordType.CNAME)
                {
                    return Task.FromResult(new[] { new DnsAnswer { DataRaw = cname } });
                }
                return Task.FromResult(Array.Empty<DnsAnswer>());
            }
        };
    }

    [Fact]
    public async Task DetectsTakeoverRisk()
    {
        var analysis = Create("alias.azurewebsites.net");
        await analysis.Analyze("example.com", new InternalLogger());
        Assert.True(analysis.IsTakeoverRisk);
    }

    [Fact]
    public async Task IgnoresSafeCname()
    {
        var analysis = Create("alias.example.net");
        await analysis.Analyze("example.com", new InternalLogger());
        Assert.False(analysis.IsTakeoverRisk);
    }

    [Theory]
    [InlineData("shop.azurewebsites.net", HostDnsState.DanglingCname, null, TakeoverStatus.Unclaimed)]
    [InlineData("shop.azurewebsites.net", HostDnsState.Resolves, null, TakeoverStatus.InUse)]
    [InlineData("shop.github.io", HostDnsState.Resolves, "<p>There isn't a GitHub Pages site here.</p>", TakeoverStatus.Unclaimed)]
    [InlineData("shop.github.io", HostDnsState.Resolves, "<h1>Our shop</h1>", TakeoverStatus.InUse)]
    [InlineData("shop.github.io", HostDnsState.DanglingCname, null, TakeoverStatus.Unknown)]
    [InlineData("shop.github.io", HostDnsState.ServerFailure, null, TakeoverStatus.Unknown)]
    [InlineData("shop.s3.amazonaws.com", HostDnsState.Resolves, "<Code>NoSuchBucket</Code>", TakeoverStatus.Unclaimed)]
    [InlineData("lb-1.eu-west-1.elb.amazonaws.com", HostDnsState.Resolves, "NoSuchBucket", TakeoverStatus.Unknown)]
    public async Task TellsFreeNamesFromUsedOnes(string target, HostDnsState state, string? page, TakeoverStatus expected)
    {
        TakeoverCnameAnalysis analysis = Create(target);
        analysis.ResolveHostOverride = (name, _) => Task.FromResult(new HostDnsStateResult { HostName = name, FinalTarget = target, State = state });
        analysis.ReadPageOverride = (_, _) => Task.FromResult<(int, Uri?, string)?>((200, null, page ?? string.Empty));

        await analysis.Analyze("shop.example.com", new InternalLogger());

        Assert.Equal(expected, analysis.Status);
        Assert.Equal(expected == TakeoverStatus.Unclaimed, analysis.Assessments.Any(finding => finding.Code == TakeoverCnameCodes.Unclaimed));
    }

    [Fact]
    public async Task FollowsRedirectsOnlyOnTheSameHost()
    {
        var asked = new List<string>();
        TakeoverCnameAnalysis analysis = Create("shop.github.io");
        analysis.ResolveHostOverride = (name, _) => Task.FromResult(new HostDnsStateResult { HostName = name, FinalTarget = "shop.github.io", State = HostDnsState.Resolves });
        analysis.ReadPageOverride = (address, _) =>
        {
            asked.Add(address.AbsoluteUri);
            return Task.FromResult<(int, Uri?, string)?>(address.Scheme == "http" ? (301, new Uri("https://shop.example.com/"), string.Empty)
                : address.AbsolutePath == "/" ? (302, new Uri("https://shop.example.com/en/"), string.Empty)
                : (302, new Uri("https://other.example.net/"), "moved"));
        };

        await analysis.Analyze("shop.example.com", new InternalLogger());

        Assert.Equal(new[] { "http://shop.example.com/", "https://shop.example.com/", "https://shop.example.com/en/" }, asked);
        Assert.Equal(TakeoverStatus.Unknown, analysis.Status);
    }

    [Fact]
    public async Task AProviderNameThatPointsToAMissingNameIsNotFree()
    {
        TakeoverCnameAnalysis analysis = Create("app.azurewebsites.net");
        analysis.ResolveHostOverride = (name, _) => Task.FromResult(new HostDnsStateResult { HostName = name, FinalTarget = "missing.example.net", State = HostDnsState.DanglingCname });

        await analysis.Analyze("shop.example.com", new InternalLogger());

        Assert.Equal(TakeoverStatus.Unknown, analysis.Status);
    }

    [Fact]
    public async Task AnAnswerFromTheOwnNetworkDoesNotShowThatTheNameIsTaken()
    {
        TakeoverCnameAnalysis analysis = Create("app.azurewebsites.net");
        analysis.ResolveHostOverride = (name, _) => Task.FromResult(new HostDnsStateResult { HostName = name, FinalTarget = "app.azurewebsites.net", State = HostDnsState.ResolvesInternalOnly });

        await analysis.Analyze("shop.example.com", new InternalLogger());

        Assert.Equal(TakeoverStatus.Unknown, analysis.Status);
    }

    [Theory]
    [InlineData(HostDnsState.ResolvesInternalOnly)]
    [InlineData(HostDnsState.ResolvesMixed)]
    public async Task ServersOfTheOwnNetworkAreNotContacted(HostDnsState state)
    {
        TakeoverCnameAnalysis analysis = Create("shop.github.io");
        analysis.ResolveHostOverride = (name, _) => Task.FromResult(new HostDnsStateResult { HostName = name, FinalTarget = "shop.github.io", State = state });
        analysis.ReadPageOverride = (_, _) => throw new InvalidOperationException("a page was read");

        await analysis.Analyze("shop.example.com", new InternalLogger());

        Assert.Equal(TakeoverStatus.Unknown, analysis.Status);
    }

#if NET8_0_OR_GREATER
    [Theory]
    [InlineData("http://shop.example.com/", "GET http://shop.example.com/ HTTP/1.1")]
    [InlineData("https://shop.example.com/", "CONNECT shop.example.com:443 HTTP/1.1")]
    public async Task PagesAreReadThroughAPrivateProxy(string address, string expected)
    {
        var listener = new System.Net.Sockets.TcpListener(System.Net.IPAddress.Loopback, 0);
        listener.Start();
        try
        {
            using var client = new System.Net.Http.HttpClient(new System.Net.Http.SocketsHttpHandler
            {
                Proxy = new System.Net.WebProxy($"http://localhost:{((System.Net.IPEndPoint)listener.LocalEndpoint).Port}"),
                ConnectCallback = TakeoverCnameAnalysis.ConnectAsync
            }) { Timeout = TimeSpan.FromSeconds(20) };
            Task<string> page = client.GetStringAsync(address);
            Task<System.Net.Sockets.TcpClient> accept = listener.AcceptTcpClientAsync();
            Assert.Same(accept, await Task.WhenAny(accept, page));
            using (System.Net.Sockets.TcpClient connection = await accept)
            using (var reader = new System.IO.StreamReader(connection.GetStream()))
            {
                Assert.Equal(expected, await reader.ReadLineAsync());
                while (await reader.ReadLineAsync() is { Length: > 0 }) { }
                await connection.GetStream().WriteAsync(System.Text.Encoding.ASCII.GetBytes("HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"));
            }
            await Assert.ThrowsAsync<System.Net.Http.HttpRequestException>(() => page);
        }
        finally
        {
            listener.Stop();
        }
    }
#endif

    [Fact]
    public async Task PagesAreReadFromPublicAddressesOnly()
    {
        var listener = new System.Net.Sockets.TcpListener(System.Net.IPAddress.Loopback, 0);
        listener.Start();
        try
        {
            var address = new Uri($"http://localhost:{((System.Net.IPEndPoint)listener.LocalEndpoint).Port}/");
            await Assert.ThrowsAsync<System.Net.Http.HttpRequestException>(() => TakeoverCnameAnalysis.ReadPageAsync(address, CancellationToken.None));
            Assert.False(listener.Pending());
        }
        finally
        {
            listener.Stop();
        }
    }

    [Theory]
    [InlineData("shop.github.io", 503, TakeoverStatus.Unknown)]
    [InlineData("shop.github.io", 429, TakeoverStatus.Unknown)]
    [InlineData("shop.github.io", 403, TakeoverStatus.Unknown)]
    [InlineData("shop.s3.amazonaws.com", 403, TakeoverStatus.InUse)]
    public async Task OnlyAnAnswerFromTheSiteShowsThatANameIsUsed(string target, int status, TakeoverStatus expected)
    {
        TakeoverCnameAnalysis analysis = Create(target);
        analysis.ResolveHostOverride = (name, _) => Task.FromResult(new HostDnsStateResult { HostName = name, FinalTarget = target, State = HostDnsState.Resolves });
        analysis.ReadPageOverride = (_, _) => Task.FromResult<(int, Uri?, string)?>((status, null, status == 403 ? "Access denied" : "There isn't a GitHub Pages site here."));

        await analysis.Analyze("shop.example.com", new InternalLogger());

        Assert.Equal(expected, analysis.Status);
    }

    [Fact]
    public async Task HonorsCancellation()
    {
        using var cts = new CancellationTokenSource();
        var analysis = new TakeoverCnameAnalysis
        {
            QueryDnsOverride = (name, type) => Task.Delay(Timeout.Infinite, cts.Token).ContinueWith(_ => Array.Empty<DnsAnswer>(), cts.Token)
        };

        var task = analysis.Analyze("example.com", new InternalLogger(), cts.Token);
        cts.Cancel();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => task);
    }
}
