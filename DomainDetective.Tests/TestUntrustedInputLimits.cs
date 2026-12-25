using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Net.Sockets;
using System.Reflection;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using DnsClientX;
using Xunit;

namespace DomainDetective.Tests;

/// <summary>Keeps the work small that a scanned domain, page or server can cause.</summary>
public class TestUntrustedInputLimits {
    private static readonly TimeSpan Limit = TimeSpan.FromSeconds(30);

    [Theory]
    [InlineData("include:n{0}.evil.test include:n{0}.evil.test -all", 30)] // 2^30 paths through 30 records
    [InlineData("include:n{0}.evil.test -all", int.MaxValue)] // a new name in every answer
    [InlineData("redirect=n{0}.evil.test", int.MaxValue)]
    public async Task SpfPoliciesThatKeepGrowingEndInTooManyLookups(string terms, int records) {
        int queries = 0;
        using var health = new DomainHealthCheck();
        health.DnsConfiguration.QueryDnsOverride = (name, type) => {
            Interlocked.Increment(ref queries);
            int index = name == "evil.test" ? 0 : int.Parse(name.Split('.')[0].Substring(1));
            return type == DnsRecordType.TXT ? Txt(index < records ? "v=spf1 " + string.Format(terms, index + 1) : "v=spf1 -all") : None();
        };

        await FinishesAsync(() => health.VerifySPF("evil.test"));

        Assert.True(health.SpfAnalysis.ExceedsDnsLookups);
        Assert.False(health.SpfAnalysis.FlattenedIpAnalysis.Complete);
        Assert.Contains(health.SpfAnalysis.Warnings, warning => warning.Contains("exceeds the limit of 10"));
        Assert.InRange(queries, 1, 300);
        await FinishesAsync(() => health.SpfAnalysis.GetFlattenedSpfTree());
        await FinishesAsync(() => health.SpfAnalysis.GetFlattenedSpf());
        Assert.InRange(queries, 1, 300);
    }

    [Fact]
    public async Task SpfRecordWithThousandsOfNamesLooksUpOnlySome() {
        int queries = 0;
        using var health = new DomainHealthCheck();
        health.DnsConfiguration.QueryDnsOverride = (name, type) => {
            Interlocked.Increment(ref queries);
            return type == DnsRecordType.TXT && name == "evil.test"
                ? Txt("v=spf1 " + string.Join(" ", Enumerable.Range(0, 3000).Select(static index => $"a:h{index}.evil.test")) + " -all") : None();
        };

        await FinishesAsync(() => health.VerifySPF("evil.test"));

        Assert.True(health.SpfAnalysis.ExceedsDnsLookups);
        Assert.InRange(queries, 1, 600);
    }

    [Fact]
    public async Task SpfCountsEveryLookupOfAnOrdinaryPolicyOverTheLimit() {
        using var health = new DomainHealthCheck();
        health.DnsConfiguration.QueryDnsOverride = (name, type) => type != DnsRecordType.TXT ? None()
            : name == "example.test" ? Txt("v=spf1 " + string.Join(" ", Enumerable.Range(0, 20).Select(static index => $"include:p{index}.test")) + " -all")
            : Txt("v=spf1 a:mail." + name + " -all");

        await FinishesAsync(() => health.VerifySPF("example.test"));

        Assert.Equal(40, health.SpfAnalysis.DnsLookupsCount);
        Assert.True(health.SpfAnalysis.FlattenedIpAnalysis.Complete);
    }

    [Fact]
    public async Task SpfCountsTheAddressLookupsOfTheDeepestPolicyThatIsFollowed() {
        using var health = new DomainHealthCheck();
        health.DnsConfiguration.QueryDnsOverride = (name, type) => type != DnsRecordType.TXT ? None()
            : name == "p19.test" ? Txt("v=spf1 a:mail.test -all")
            : Txt($"v=spf1 include:p{(name == "example.test" ? 0 : int.Parse(name.Substring(1, name.IndexOf('.') - 1)) + 1)}.test -all");

        await health.VerifySPF("example.test");

        Assert.Equal(21, health.SpfAnalysis.DnsLookupsCount);
        Assert.Contains(health.SpfAnalysis.Warnings, static warning => warning.Contains("requires 21 DNS lookups"));
    }

    [Fact]
    public async Task SpfTreeKeepsTheTermsAfterAnIncludeThatIsNotFollowed() {
        using var health = new DomainHealthCheck();
        health.DnsConfiguration.QueryDnsOverride = (name, type) => type != DnsRecordType.TXT ? None()
            : name == "example.test" ? Txt("v=spf1 " + string.Join(" ", Enumerable.Range(0, 101).Select(static index => $"include:p{index}.test")) + " ip4:192.0.2.1 -all")
            : Txt("v=spf1 -all");
        await health.VerifySPF("example.test");

        var tree = await health.SpfAnalysis.GetFlattenedSpfTree();

        Assert.Equal(new[] { "ip4:192.0.2.1", "-all" }, tree.Skip(tree.Count - 2));
    }

    [Fact]
    public async Task CancellingStopsAnSpfIncludeLookup() {
        using var cancellation = new CancellationTokenSource();
        using var health = new DomainHealthCheck();
        health.DnsConfiguration.QueryDnsOverride = (name, _) => {
            if (name == "example.test") { return Txt("v=spf1 include:slow.test -all"); }
            cancellation.Cancel();
            return new TaskCompletionSource<DnsAnswer[]>().Task;
        };

        await FinishesAsync(() => Assert.ThrowsAnyAsync<OperationCanceledException>(() => health.VerifySPF("example.test", cancellation.Token)));
    }

    [Theory]
    [InlineData("<title>")]
    [InlineData("<meta name=\"generator\" ")]
    [InlineData("<link rel=\"preload\" ")]
    [InlineData("<link  href=")]
    [InlineData("<a ")]
    [InlineData("<script type=\"application/ld+json\">")]
    [InlineData("connect.facebook.net/")]
    public async Task HostilePagesDoNotStallTheWebScan(string fragment) {
        Skip.IfNot(HttpListener.IsSupported, "HttpListener not supported");
        string page = string.Concat(Enumerable.Repeat(fragment, 1024 * 1024 / fragment.Length));

        var scan = await ScanAsync(page);

        Assert.True(scan.AnalysisComplete);
    }

    [Fact]
    public async Task WebScanReadsTagsWhateverTheirAttributeOrder() {
        Skip.IfNot(HttpListener.IsSupported, "HttpListener not supported");

        var scan = await ScanAsync("<html><head><title lang=\"en\"> Shop &amp; more </title>"
            + "<meta content='WordPress 6.4.2' name='generator'>"
            + "<link href=\"https://cdn.example.test/\" rel=\"preconnect\">"
            + "<script type=\"application/ld+json\">{\"@type\":\"Organization\"}</script></head></html>");

        Assert.Equal("Shop & more", scan.PageTitle);
        Assert.Contains(scan.TechDetails, detail => detail.Name == "WordPress" && detail.Version == "6.4.2");
        Assert.Equal("cdn.example.test", Assert.Single(scan.LinkHints).Host);
        Assert.True(scan.StructuredDataTypes.ContainsKey("Organization"));
    }

    [Theory]
    [InlineData("<script>")]
    [InlineData("<style>")]
    [InlineData("<")]
    public async Task HostilePagesDoNotStallTheContentComparison(string fragment) {
        string page = "login portal " + string.Concat(Enumerable.Repeat(fragment, 1024 * 1024 / fragment.Length));

        await FinishesAsync(() => Task.Run(() => TyposquattingContentFingerprinting.Build(page)));
    }

    [Fact]
    public void ContentComparisonIgnoresMarkupScriptsAndStyles() {
        const string words = "sign in to your example account and check the latest invoices";
        var plain = TyposquattingContentFingerprinting.Build(words);
        var page = TyposquattingContentFingerprinting.Build("<style>p{color:red}</style><p class=\"a\">sign in to your example</p><SCRIPT src=x>var hidden = '<p>';</SCRIPT ><b>account</b> and check the latest invoices");

        Assert.NotNull(plain);
        Assert.Equal(plain!.SimHash, page!.SimHash);
    }

    [Theory]
    [InlineData("Allow: /shop\nDisallow: /shop/cart", "/shop/cart/1", false)]
    [InlineData("Allow: /shop\nDisallow: /shop/cart", "/shop/list", true)]
    [InlineData("Allow: /page\nDisallow: /page", "/page", true)]
    [InlineData("Disallow: /*.pdf$", "/files/report.pdf", false)]
    [InlineData("Disallow: /*.pdf$", "/files/report.pdf.html", true)]
    [InlineData("Disallow: /*/private*/x", "/a/private/b/x", false)]
    public void TheMostSpecificRobotsRuleWins(string rules, string path, bool allowed) =>
        Assert.Equal(allowed, WebStaticScanAnalysis.ParseRobotsRules("User-agent: *\n" + rules).IsAllowed(path));

    [Fact]
    public void MoreRobotsRulesThanAreKeptAllowNothing() {
        var rules = WebStaticScanAnalysis.ParseRobotsRules("User-agent: *\n" + string.Concat(Enumerable.Repeat("Allow: /public\n", 60_000)) + "Disallow: /");

        Assert.False(rules.IsAllowed("/private"));
    }

    [Fact]
    public async Task RobotsRulesWithManyWildcardsMatchQuickly() {
        var rules = WebStaticScanAnalysis.ParseRobotsRules("User-agent: *\nDisallow: /" + string.Concat(Enumerable.Repeat("*a", 40)) + "*b");

        await FinishesAsync(() => Task.Run(() => Assert.True(rules.IsAllowed("/" + new string('a', 5000)))));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task EndlessWhoisReplyIsRejected(bool fromRegistrar) {
        using var stop = new CancellationTokenSource();
        var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        string address = "127.0.0.1:" + ((IPEndPoint)listener.LocalEndpoint).Port;
        long sent = 0;
        var server = Task.Run(async () => {
            if (fromRegistrar) {
                using var registry = await listener.AcceptTcpClientAsync();
                byte[] referral = Encoding.ASCII.GetBytes("Registrar: Registry entry\r\nWhois Server: " + address + "\r\n");
                using var query = new StreamReader(registry.GetStream());
                await query.ReadLineAsync(); // closing with an unread query resets the connection
                await registry.GetStream().WriteAsync(referral, 0, referral.Length);
            }
            using var client = await listener.AcceptTcpClientAsync();
            using var stream = client.GetStream();
            byte[] line = Encoding.ASCII.GetBytes(new string('x', 8190) + "\r\n");
            try {
                while (!stop.IsCancellationRequested) {
                    await stream.WriteAsync(line, 0, line.Length, stop.Token);
                    sent += line.Length;
                }
            } catch (Exception ex) when (ex is IOException || ex is OperationCanceledException) { }
        });
        try {
            var whois = new WhoisAnalysis {
                Timeout = TimeSpan.FromSeconds(20), FollowReferral = fromRegistrar,
                WhoisData = "previous domain", Registrar = "Previous registrar", NameServers = { "ns.previous.test" }
            };
            var servers = (Dictionary<string, string>)typeof(WhoisAnalysis).GetField("WhoisServers", BindingFlags.NonPublic | BindingFlags.Instance)!.GetValue(whois)!;
            servers["flood"] = address;

            await FinishesAsync(() => whois.QueryWhoisServer("example.flood"));

            Assert.Contains(whois.Assessments, item => item.Code == WhoisCodes.QueryFailed && item.Message.Contains("larger than"));
            Assert.Equal(fromRegistrar, whois.WhoisData.Contains("Registry entry"));
            Assert.NotEqual("Previous registrar", whois.Registrar);
            Assert.Empty(whois.NameServers);
            Assert.InRange(sent, 1, 64 * 1024 * 1024);
        } finally {
            stop.Cancel();
            listener.Stop();
            await server;
        }
    }

    [Fact]
    public async Task DirectoryExposureDoesNotDownloadTheFilesItFinds() {
        Skip.IfNot(HttpListener.IsSupported, "HttpListener not supported");
        using var server = StartListener(out var url);
        using var stop = new CancellationTokenSource();
        var peer = ServeAsync(server, async context => {
            if (context.Request.Url!.AbsolutePath != "/.env") {
                context.Response.StatusCode = 404;
                return;
            }
            context.Response.SendChunked = true;
            var block = new byte[64 * 1024];
            while (!stop.IsCancellationRequested) { await context.Response.OutputStream.WriteAsync(block, 0, block.Length, stop.Token); }
        });
        try {
            var analysis = new DirectoryExposureAnalysis { Timeout = TimeSpan.FromSeconds(5) };

            await FinishesAsync(() => analysis.Analyze(url, new InternalLogger()));

            Assert.Contains(".env", analysis.ExposedPaths);
        } finally {
            stop.Cancel();
            server.Stop();
            await peer;
        }
    }

    private static async Task<WebStaticScanAnalysis> ScanAsync(string page) {
        using var server = StartListener(out var url);
        var peer = ServeAsync(server, async context => {
            context.Response.ContentType = "text/html";
            if (context.Request.HttpMethod != "GET" || context.Request.Url!.AbsolutePath != "/") { return; }
            byte[] bytes = Encoding.UTF8.GetBytes(page);
            await context.Response.OutputStream.WriteAsync(bytes, 0, bytes.Length);
        });
        try {
            using var configuration = new DnsConfiguration {
                QueryDnsResponseOverride = (_, _, _) => Task.FromResult(new DnsResponse { Status = DnsResponseCode.NoError })
            };
            var scan = new WebStaticScanAnalysis {
                FollowLinks = true, LinkMaxDepth = 1, SkipThirdParty = true, LinkFirstPartyOnly = true, RespectRobots = true,
                DnsConfiguration = configuration, AnalysisTimeout = TimeSpan.FromSeconds(25)
            };
            await FinishesAsync(() => scan.Analyze(url, new InternalLogger()));
            return scan;
        } finally {
            server.Stop();
            await peer;
        }
    }

    private static Task ServeAsync(HttpListener listener, Func<HttpListenerContext, Task> respond) => Task.Run(async () => {
        while (listener.IsListening) {
            HttpListenerContext context;
            try { context = await listener.GetContextAsync(); } catch (Exception ex) when (ex is HttpListenerException || ex is ObjectDisposedException) { return; }
            _ = Task.Run(async () => {
                try {
                    await respond(context);
                    context.Response.Close();
                } catch (Exception ex) when (ex is IOException || ex is HttpListenerException || ex is ObjectDisposedException || ex is OperationCanceledException) {
                    context.Response.Abort();
                }
            });
        }
    });

    private static HttpListener StartListener(out string url) {
        int port = PortHelper.GetFreePort();
        var listener = new HttpListener();
        url = $"http://localhost:{port}/";
        listener.Prefixes.Add(url);
        try { listener.Start(); } finally { PortHelper.ReleasePort(port); }
        return listener;
    }

    private static async Task FinishesAsync(Func<Task> action) {
        Task work = Task.Run(action);
        Assert.True(work == await Task.WhenAny(work, Task.Delay(Limit)), $"Still running after {Limit.TotalSeconds:0} seconds.");
        await work;
    }

    private static Task<DnsAnswer[]> Txt(string record) => Task.FromResult(new[] { new DnsAnswer { Type = DnsRecordType.TXT, DataRaw = record } });
    private static Task<DnsAnswer[]> None() => Task.FromResult(Array.Empty<DnsAnswer>());
}
