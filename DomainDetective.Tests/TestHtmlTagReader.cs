using System.Net;
using System.Net.Http;
using System.Text;
using DomainDetective.Helpers;

namespace DomainDetective.Tests;

public class TestHtmlTagReader {
    [Theory]
    [InlineData("<link rel=\"canonical\" href=\"/target\">", "https://site.example/target")]
    [InlineData("<LINK HREF='/a?x=1&amp;y=2' data-x=\"a>b\" REL='Canonical' />", "https://site.example/a?x=1&y=2")]
    [InlineData("<link rel=canonical href=/target>", "https://site.example/target")]
    [InlineData("<!-- <link rel=\"canonical\" href=\"/old\"> --><link rel=\"canonical\" href=\"/target\">", "https://site.example/target")]
    [InlineData("<script>document.write('<link rel=\"canonical\" href=\"/js')</script><link rel=\"canonical\" href=\"/target\">", "https://site.example/target")]
    [InlineData("<!--><link rel=\"canonical\" href=\"/target\">", "https://site.example/target")]
    [InlineData("<!---><link rel=\"canonical\" href=\"/target\">", "https://site.example/target")]
    [InlineData("<!-- old --!><link rel=\"canonical\" href=\"/target\">", "https://site.example/target")]
    [InlineData("<script>const s='</scripture><textarea>';</script><link rel=\"canonical\" href=\"/target\">", "https://site.example/target")]
    [InlineData("<link rel=\"stylesheet\" href=\"/site.css\"><a href=\"/target\">canonical</a>", null)]
    public async Task SitemapReadsTheCanonicalLink(string head, string? expected) {
        var probe = await ProbeAsync("<!doctype html><html><head>" + head + "</head></html>");
        Assert.Equal(expected, probe.CanonicalUrl);
        Assert.False(probe.NoIndex);
    }

    [Fact]
    public async Task SitemapReadsTheRobotsDirective() {
        Assert.True((await ProbeAsync("<meta content='follow, NoIndex' name='robots'>")).NoIndex);
        Assert.False((await ProbeAsync("<meta name='description' content='noindex'>")).NoIndex);
    }

    // Each unit starts a tag or element that never ends, which made the previous patterns rescan the rest of the page.
    [Theory]
    [InlineData("<link rel=\"canonical\" ")]
    [InlineData("<link rel=\"canonical\" >")]
    [InlineData("<meta name=\"robots\" ")]
    [InlineData("<title> ")]
    [InlineData("<h1>")]
    [InlineData("<!--")]
    [InlineData("<!--!-")]
    [InlineData("<script></scripts")]
    [InlineData("<a b=\"")]
    [InlineData("<")]
    public async Task HostilePagesAreReadInOnePass(string unit) {
        var html = string.Concat(Enumerable.Repeat(unit, 262144 / unit.Length));
        var work = Task.Run(async () => {
            await ProbeAsync(html);
            await new AgentReadinessAnalysis { HttpHandlerFactory = () => Serve(html) }.AnalyzeAsync("site.example");
        });
        Assert.Same(work, await Task.WhenAny(work, Task.Delay(TimeSpan.FromSeconds(30))));
        await work;
    }

    private static async Task<SitemapUrlProbe> ProbeAsync(string html) {
        var analysis = new SitemapAnalysis { HttpHandlerFactory = () => Serve(html) };
        await analysis.AnalyzeAsync("https://site.example/", options: new SitemapAnalysisOptions { MaxUrlProbes = 1 });
        return Assert.Single(analysis.UrlProbes);
    }

    private static HttpStubMessageHandler Serve(string html) => new((request, _) => request.RequestUri!.AbsolutePath switch {
        "/sitemap.xml" => new HttpResponseMessage(HttpStatusCode.OK) {
            Content = new StringContent("<urlset xmlns=\"http://www.sitemaps.org/schemas/sitemap/0.9\"><url><loc>https://site.example/page</loc></url></urlset>", Encoding.UTF8, "application/xml")
        },
        "/" or "/page" => new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent(html, Encoding.UTF8, "text/html") },
        _ => new HttpResponseMessage(HttpStatusCode.NotFound)
    });
}
