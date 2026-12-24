using System.Reflection;
using System.Text.Json;
using DomainDetective.PowerShell;
using DomainDetective.Reports;
using DomainDetective.Views;

namespace DomainDetective.Tests.Reports;

[Collection("ExportDefaults")]
public sealed class TestPowerShellExports : IDisposable {
    private readonly string _directory = Path.Combine(Path.GetTempPath(), "dd-exports-" + Guid.NewGuid().ToString("N"));
    private readonly bool _openInBrowser = ExportDefaults.OpenInBrowser;

    public TestPowerShellExports() {
        ExportDefaults.OpenInBrowser = false;
    }

    public void Dispose() {
        ExportDefaults.OpenInBrowser = _openInBrowser;
        if (Directory.Exists(_directory)) {
            Directory.Delete(_directory, true);
        }
    }

    [Fact]
    public async Task SeveralDomainsShareANamedFile() {
        await ExportMxAsync(Path.Combine(_directory, "mx.html"));

        string html = File.ReadAllText(Path.Combine(_directory, "mx.html"));
        Assert.Contains("one.example", html);
        Assert.Contains("two.example", html);
        using var json = JsonDocument.Parse(File.ReadAllText(Path.Combine(_directory, "mx.json")));
        Assert.Equal(new[] { "one.example", "two.example" }, json.RootElement.EnumerateObject().Select(property => property.Name));
    }

    [Fact]
    public async Task SeveralDomainsKeepTheirOwnFilesInAFolder() {
        await ExportMxAsync(_directory);

        string[] names = Directory.GetFiles(_directory).Select(path => Path.GetFileName(path)).ToArray();
        Assert.Equal(4, names.Length);
        foreach (string domain in new[] { "one_example", "two_example" }) {
            Assert.Single(names, name => name.StartsWith(domain, StringComparison.Ordinal) && name.EndsWith(".html", StringComparison.Ordinal));
            Assert.Single(names, name => name.StartsWith(domain, StringComparison.Ordinal) && name.EndsWith(".json", StringComparison.Ordinal));
        }
    }

    [Fact]
    public async Task SubjectsWithTheSameFileNameKeepTheirOwnFiles() {
        await ExportMxAsync(_directory, "a_b.example", "a.b.example");

        Assert.Equal(2, Directory.GetFiles(_directory, "*.json").Length);
        Assert.Equal(2, Directory.GetFiles(_directory, "*.html").Length);
    }

    [Fact]
    public async Task AnEmptyResultIsStillWritten() {
        string path = Path.Combine(_directory, "failures.json");
        using var cmdlet = new CmdletTestDmarcAggregate { ExportFormat = new[] { ReportFormat.Json }, ExportPath = path };
        cmdlet.AddExport("dmarc-aggregate-ip", "DMARC Aggregate Report", Array.Empty<object>());

        await FinishAsync(cmdlet);

        Assert.Equal("[]", File.ReadAllText(path));
    }

    [Fact]
    public async Task ADomainWithoutDkimSelectorsStaysInTheReport() {
        string path = Path.Combine(_directory, "dkim.html");
        using var cmdlet = new CmdletTestDkimRecord { ExportFormat = new[] { ReportFormat.Html, ReportFormat.Json }, ExportPath = path };
        cmdlet.AddExport("none.example", "DKIM Report", CmdletTestDkimRecord.NoSelectorsFound("none.example", new DkimAnalysis()), Array.Empty<object>());

        await FinishAsync(cmdlet);

        Assert.Contains("None of the common DKIM selectors exist", File.ReadAllText(path));
        Assert.Equal("[]", File.ReadAllText(Path.ChangeExtension(path, ".json")));
    }

    [Fact]
    public async Task AFailedSelectorLookupIsNotReportedAsAMissingSelector() {
        bool failed = false;
        var dns = new DnsConfiguration {
            QueryDnsOverride = (name, type) => {
                if (!failed && !name.StartsWith("_adsp", StringComparison.Ordinal)) {
                    failed = true;
                    throw new DnsQueryFailureException(name, type, new DnsClientX.DnsResponse { Status = DnsClientX.DnsResponseCode.ServerFailure });
                }
                return Task.FromResult(Array.Empty<DnsClientX.DnsAnswer>());
            }
        };
        var analysis = new DkimAnalysis { SelectorQueryConcurrency = 1 };
        await analysis.QueryWellKnownSelectors("some.example", dns, new InternalLogger());

        var finding = Assert.Single(CmdletTestDkimRecord.NoSelectorsFound("some.example", analysis).Assessments);

        Assert.Contains("queries failed for 1 of", finding.Message);

        await analysis.QueryWellKnownSelectors("some.example", dns, new InternalLogger());
        Assert.Empty(analysis.Assessments);
    }

    [Fact]
    public async Task JsonKeyCanDifferFromTheFileName() {
        string path = Path.Combine(_directory, "propagation.json");
        using var cmdlet = new CmdletTestMxRecord { ExportFormat = new[] { ReportFormat.Json }, ExportPath = path };
        foreach (string domain in new[] { "one.example", "two.example" }) {
            cmdlet.AddExport(domain + "-A", "Report", new MxInfo { Subject = domain }, new { domain }, null, domain);
        }

        await FinishAsync(cmdlet);

        using var json = JsonDocument.Parse(File.ReadAllText(path));
        Assert.Equal(new[] { "one.example", "two.example" }, json.RootElement.EnumerateObject().Select(property => property.Name));
    }

    [Fact]
    public void GeneratedFileNamesAreValidForUrlsAndIPv6Addresses() {
        string path = ReportPathHelper.ResolveOutputPath(_directory, null, "https://[2001:db8::1]/a?b", ReportFormat.Json);

        Assert.Equal(_directory, Path.GetDirectoryName(path));
        Assert.StartsWith("https___[2001_db8__1]_a_b_", Path.GetFileName(path));
    }

    [Theory]
    [MemberData(nameof(AnalysisTypes))]
    public void EveryAnalysisBehindAViewCanBeWrittenAsJson(Type type) {
        object analysis = Activator.CreateInstance(type, nonPublic: true)!;

        Assert.Equal(JsonValueKind.Object, JsonSerializer.SerializeToElement(analysis, type, Helpers.JsonOptions.Default).ValueKind);
    }

    public static IEnumerable<object[]> AnalysisTypes() => typeof(SpfRecordInfo).Assembly.GetTypes()
        .Where(type => type.Namespace == typeof(SpfRecordInfo).Namespace)
        .Select(type => type.GetProperty("Raw")?.PropertyType)
        .Where(type => type is { IsClass: true } && type != typeof(string)
            && type.GetConstructor(BindingFlags.Instance | BindingFlags.Public | BindingFlags.NonPublic, null, Type.EmptyTypes, null) != null)
        .Distinct().Select(type => new object[] { type! });

    private static async Task ExportMxAsync(string path, params string[] domains) {
        using var cmdlet = new CmdletTestMxRecord { ExportFormat = new[] { ReportFormat.Html, ReportFormat.Json }, ExportPath = path };
        foreach (string domain in domains.Length > 0 ? domains : new[] { "one.example", "two.example" }) {
            cmdlet.AddExport(domain, "MX Report", new MxInfo { Subject = domain, Check = HealthCheckType.MX, Raw = new MXAnalysis() });
        }
        await FinishAsync(cmdlet);
    }

    private static async Task FinishAsync(AsyncPSCmdlet cmdlet) {
        await (Task)typeof(AsyncPSCmdlet).GetMethod("EndProcessingAsync", BindingFlags.Instance | BindingFlags.NonPublic)!.Invoke(cmdlet, null)!;
    }
}
