#if NET10_0_OR_GREATER || NET472
using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Management.Automation;
using System.Management.Automation.Runspaces;
using DomainDetective.PowerShell;

namespace DomainDetective.Tests;

public sealed class TestCmdletResultAccuracy : IDisposable {
    private readonly string _root = Path.Combine(Path.GetTempPath(), "dd-cmdlets-" + Guid.NewGuid().ToString("N"));

    public TestCmdletResultAccuracy() => Directory.CreateDirectory(_root);

    public void Dispose() => Directory.Delete(_root, true);

    private string Report(string file, string id, string ip, int count, string reporter = "example.net") {
        string path = Path.Combine(_root, file);
        File.WriteAllText(path, $"""
            <feedback>
              <report_metadata><org_name>{reporter}</org_name><email>reports@example.net</email><report_id>{id}</report_id>
                <date_range><begin>1700000000</begin><end>1700086399</end></date_range></report_metadata>
              <policy_published><domain>example.com</domain><p>reject</p></policy_published>
              <record>
                <row><source_ip>{ip}</source_ip><count>{count}</count>
                  <policy_evaluated><disposition>none</disposition><dkim>fail</dkim><spf>fail</spf></policy_evaluated></row>
                <identifiers><header_from>example.com</header_from></identifiers>
                <auth_results><spf><domain>example.com</domain><result>fail</result></spf></auth_results>
              </record>
            </feedback>
            """);
        return path;
    }

    private (IReadOnlyList<PSObject> Output, IReadOnlyList<ErrorRecord> Errors) Run(Type cmdlet, string name, object[] input, params (string Name, object? Value)[] parameters) {
        var state = InitialSessionState.CreateDefault2();
        state.Commands.Add(new SessionStateCmdletEntry(name, cmdlet, null));
        using Runspace runspace = RunspaceFactory.CreateRunspace(state);
        runspace.Open();
        runspace.SessionStateProxy.Path.SetLocation(_root);
        using var shell = System.Management.Automation.PowerShell.Create();
        shell.Runspace = runspace;
        shell.AddCommand(name);
        foreach (var (parameter, value) in parameters) {
            if (value == null) shell.AddParameter(parameter);
            else shell.AddParameter(parameter, value);
        }
        var output = shell.Invoke(input).ToList();
        return (output, shell.Streams.Error.ToList());
    }

    private (IReadOnlyList<PSObject> Output, IReadOnlyList<ErrorRecord> Errors) Summarize(object[] input, params (string Name, object? Value)[] parameters)
        => Run(typeof(CmdletTestDmarcAggregate), "Test-DDDmarcAggregate", input, parameters);

    [Fact]
    public void DmarcReportsFromThePipelineShareOneSummary() {
        object[] input = { Report("a.xml", "1", "192.0.2.1", 2), Report("copy.xml", "1", "192.0.2.1", 2), Report("b.xml", "2", "192.0.2.1", 3) };
        Assert.Equal(7, Assert.IsType<DmarcAggregateSummary>(Assert.Single(Summarize(input).Output).BaseObject).TotalCount);
        Assert.Equal(5, Assert.IsType<DmarcAggregateSummary>(Assert.Single(Summarize(input, ("Deduplicate", null)).Output).BaseObject).TotalCount);
    }

    [Fact]
    public void DeduplicationKeepsReportsOfDifferentReceiversAndLargeTotals() {
        object[] input = { Report("a.xml", "1", "192.0.2.1", 1_500_000_000), Report("b.xml", "1", "192.0.2.1", 1_500_000_000, "example.org") };
        Assert.Equal(3_000_000_000, Assert.IsType<DmarcAggregateSummary>(Assert.Single(Summarize(input, ("Deduplicate", null)).Output).BaseObject).TotalCount);
    }

    [Fact]
    public void MissingDmarcReportIsAnError() {
        var (output, errors) = Summarize(new object[] { "missing.xml" });
        Assert.Empty(output);
        Assert.Contains("ReportNotFound", Assert.Single(errors).FullyQualifiedErrorId);
    }

    [Fact]
    public void JsonIsTheOnlyOutputWhenAsked() {
        var (output, _) = Summarize(new object[] { Report("a.xml", "1", "192.0.2.1", 2) }, ("Json", null));
        string json = Assert.IsType<string>(Assert.Single(output).BaseObject);
        using var parsed = System.Text.Json.JsonDocument.Parse(json);
        Assert.Equal(1, parsed.RootElement.GetArrayLength());
    }

    [Fact]
    public void ExportedDmarcSummaryContainsItsRows() {
        var (_, errors) = Summarize(new object[] { Report("a.xml", "1", "192.0.2.77", 2) }, ("SummarizeBy", "Ip"),
            ("ExportFormat", new[] { DomainDetective.Reports.ReportFormat.Html, DomainDetective.Reports.ReportFormat.Markdown }), ("ExportPath", "out.html"));
        Assert.Empty(errors);
        Assert.Contains("192.0.2.77", File.ReadAllText(Path.Combine(_root, "out.html")));
        Assert.Contains("192.0.2.77", File.ReadAllText(Path.Combine(_root, "out.md")));
    }

    [Fact]
    public void ServersFileIsReadFromTheCurrentLocation() {
        File.WriteAllText(Path.Combine(_root, "servers.json"), "[]");
        var (_, errors) = Run(typeof(CmdletTestDnsPropagation), "Test-DDDnsPropagation", Array.Empty<object>(),
            ("DomainName", "example.com"), ("RecordType", "A"), ("ServersFile", "servers.json"), ("SnapshotPath", "snapshots"));
        Assert.DoesNotContain(errors, error => error.Exception is FileNotFoundException);
    }
}
#endif
