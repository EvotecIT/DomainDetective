namespace DomainDetective.CLI.Tests;

/// <summary>What scripts rely on: exit codes, and results alone on standard output.</summary>
[Collection("HttpListener")]
public class TestCommandLineContract {
    [Theory]
    [InlineData("--jsn", "check", "example.com", "--jsn")]
    [InlineData("SPFF", "check", "example.com", "--checks", "SPF,SPFF")]
    [InlineData("99999", "check", "example.com", "--dane-ports", "25,99999")]
    [InlineData("nowhere", "check", "example.com", "--dns-endpoints", "nowhere")]
    [InlineData("at least one domain", "check")]
    [InlineData("--domain", "DnsPropagation")]
    [InlineData("not-a-format", "report", "example.com", "--format", "not-a-format")]
    [InlineData("--file or --header", "AnalyzeARC", "--json")]
    [InlineData("Cloudfare", "DnsBenchmark", "--servers", "Cloudfare")]
    [InlineData("listed twice", "DnsBenchmark", "--servers", "Quad9,quad9")]
    [InlineData("Name the record types", "DnsBenchmark", "--types", "ANY")]
    [InlineData("the limit is 5000", "DnsBenchmark", "--servers", "Quad9", "--domains", "example.com", "--attempts", "2500")]
    [InlineData("'NOPE' is not a record type", "DnsBenchmark", "--types", "A,NOPE")]
    public async Task MistakesInTheCommandAreRejectedBeforeAnythingRuns(string expected, params string[] args) {
        using var output = new ConsoleCapture();
        Assert.Equal(2, await Program.CreateApp().RunAsync(args));
        Assert.Contains(expected, output.Messages, StringComparison.Ordinal);
        Assert.Empty(output.Results);
    }

    [Fact]
    public void ExamplesInTheHelpUseOptionsThatExist() {
        var app = Program.CreateApp();
        var broken = app.Subcommands.SelectMany(static command => command.Examples)
            .Select(example => (example.Code, Problems: app.Parse(example.Code.Substring("DomainDetective ".Length)).Errors))
            .Where(static example => example.Problems.Count > 0)
            .Select(static example => $"{example.Code}: {string.Join("; ", example.Problems.Select(static problem => problem.Message))}");
        Assert.Empty(broken);
    }

    [Fact]
    public async Task JsonResultsStayParseableWhenThereIsAlsoAWarning() {
        string missing = Path.Combine(Path.GetTempPath(), "dd-no-runs-" + Guid.NewGuid().ToString("N"));
        using var output = new ConsoleCapture();
        Assert.Equal(0, await Program.CreateApp().RunAsync(new[] { "RunsList", "--json", "--artifacts-dir", missing }));
        using var document = System.Text.Json.JsonDocument.Parse(output.Results);
        Assert.Equal(0, document.RootElement.GetArrayLength());
        Assert.Contains(missing, output.Messages, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData(true, "", "wizard --interactive --pause-exit")]
    [InlineData(false, "", "--help")]
    [InlineData(false, "--domain example.com", "wizard --domain example.com")]
    [InlineData(false, "--no-color --domain example.com", "wizard --no-color --domain example.com")]
    [InlineData(false, "--no-color check example.com", "--no-color check example.com")]
    [InlineData(false, "--version", "--version")]
    public void ScanOptionsWorkWithoutNamingTheCommand(bool interactive, string args, string expected) =>
        Assert.Equal(expected, string.Join(' ', Program.Normalize(args.Split(' ', StringSplitOptions.RemoveEmptyEntries), interactive)));

    [Fact]
    public void BenchmarkServersAreAskedTheSameWayUnlessHttpsIsWanted() {
        static string[] Describe(string? servers, bool https) => DnsBenchmarkCommand.Targets(servers, https)
            .Select(static target => $"{target.DisplayName} {target.ExplicitEndpoint?.ToString() ?? target.BuiltInEndpoint.ToString()}").ToArray();

        Assert.Equal(new[] { "Current server System", "Cloudflare 1.1.1.1:53", "Google 8.8.8.8:53", "Quad9 9.9.9.9:53", "OpenDNS 208.67.222.222:53", "AdGuard 94.140.14.14:53" }, Describe(null, https: false));
        Assert.Equal(new[] { "Current server System", "Quad9 Quad9", "Office 192.0.2.53:53", "https://dns.example/q?a=b https://dns.example/q?a=b" },
            Describe("quad9, Office=192.0.2.53, https://dns.example/q?a=b", https: true));
    }

    [Fact]
    public void DmarcRecordLeavesOutUnansweredTags() {
        Assert.Equal("v=DMARC1; p=none;", BuildDmarcCommand.BuildRecord("none", "", "", "", "", "", ""));
        Assert.Equal("v=DMARC1; p=reject; sp=quarantine; rua=mailto:dmarc@example.com; adkim=s;",
            BuildDmarcCommand.BuildRecord("reject", "quarantine", "mailto:dmarc@example.com", "", "", "s", ""));
    }
}
