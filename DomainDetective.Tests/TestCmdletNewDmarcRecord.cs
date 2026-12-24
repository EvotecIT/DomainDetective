using System;
using System.Collections.Generic;
using ConsoleMonster.Interactive;
using DomainDetective.PowerShell;
using Pwsh = System.Management.Automation.PowerShell;
using System.Net;
using System.IO;
using System.Threading.Tasks;
using Xunit;
using Xunit.Sdk;

namespace DomainDetective.Tests;

[Collection("HttpListener")]
public class TestCmdletNewDmarcRecord {
#if NET8_0
    // The PowerShell SDK has no net8.0 assembly, so this target only has the PowerShellStandard reference stubs.
    private const string? HostSkipReason = "The PowerShell SDK is not available on net8.0";
#else
    private const string? HostSkipReason = null;
#endif

    [Fact(Skip = HostSkipReason)]
    public async Task PublishesRecordSuccessfully() {
        Skip.If(!HttpListener.IsSupported, "HttpListener not supported");
        using var listener = new HttpListener();
        var port = PortHelper.GetFreePort();
        var prefix = $"http://localhost:{port}/";
        listener.Prefixes.Add(prefix);
        listener.Start();
        PortHelper.ReleasePort(port);
        string? body = null;
        var serverTask = Task.Run(async () => {
            var ctx = await listener.GetContextAsync();
            using var reader = new StreamReader(ctx.Request.InputStream, ctx.Request.ContentEncoding);
            body = await reader.ReadToEndAsync();
            ctx.Response.StatusCode = 200;
            ctx.Response.Close();
        });

        try {
            using var ps = Pwsh.Create();
            ps.AddCommand("Import-Module").AddArgument(typeof(CmdletNewDmarcRecord).Assembly.Location).Invoke();
            ps.Commands.Clear();
            ps.AddCommand("New-DmarcRecord")
                .AddParameter("Policy", "reject")
                .AddParameter("DomainName", "example.com")
                .AddParameter("DnsApiUrl", prefix)
                .AddParameter("Publish");
            var results = ps.Invoke();

            Assert.Empty(ps.Streams.Error);
            Assert.Empty(ps.Streams.Warning);
            Assert.Single(results);
            Assert.Equal("v=DMARC1; p=reject;", results[0].BaseObject.ToString());
            await serverTask;
            Assert.Contains("domain=example.com", body);
        } finally {
            listener.Stop();
        }
    }

    [Fact(Skip = HostSkipReason)]
    public async Task WarnsWhenPublishFails() {
        Skip.If(!HttpListener.IsSupported, "HttpListener not supported");
        using var listener = new HttpListener();
        var port2 = PortHelper.GetFreePort();
        var prefix = $"http://localhost:{port2}/";
        listener.Prefixes.Add(prefix);
        listener.Start();
        PortHelper.ReleasePort(port2);
        var serverTask = Task.Run(async () => {
            var ctx = await listener.GetContextAsync();
            ctx.Response.StatusCode = 500;
            ctx.Response.Close();
        });

        try {
            using var ps = Pwsh.Create();
            ps.AddCommand("Import-Module").AddArgument(typeof(CmdletNewDmarcRecord).Assembly.Location).Invoke();
            ps.Commands.Clear();
            ps.AddCommand("New-DmarcRecord")
                .AddParameter("Policy", "reject")
                .AddParameter("DomainName", "example.com")
                .AddParameter("DnsApiUrl", prefix)
                .AddParameter("Publish");
            var results = ps.Invoke();
            Assert.Empty(ps.Streams.Error);
            Assert.Equal("Publish failed: InternalServerError", Assert.Single(ps.Streams.Warning).Message);
            await serverTask;
        } finally {
            listener.Stop();
        }
    }

    [Fact(Skip = HostSkipReason)]
    public void RejectsNegativeReportingInterval() {
        using var ps = Pwsh.Create();
        ps.AddCommand("Import-Module").AddArgument(typeof(CmdletNewDmarcRecord).Assembly.Location).Invoke();
        ps.Commands.Clear();
        ps.AddCommand("New-DmarcRecord").AddParameter("ReportingInterval", -1).AddParameter("StepByStep");

        var error = Assert.ThrowsAny<System.Management.Automation.ParameterBindingException>(() => ps.Invoke());

        Assert.Equal("ReportingInterval", error.ParameterName);
    }

    [Fact]
    public void StepByStepLeavesOptionalValuesBlank() {
        var cmdlet = new CmdletNewDmarcRecord();
        var console = new ScriptedConsole("", "", "", "", "", "", "", "", "", "", "", "");

        cmdlet.PromptForParameters(console.Options);

        Assert.Equal("none", cmdlet.Policy);
        Assert.Null(cmdlet.SubPolicy);
        Assert.True(string.IsNullOrEmpty(cmdlet.AggregateUri));
        Assert.Null(cmdlet.Percent);
        Assert.Null(cmdlet.DkimAlignment);
        Assert.Null(cmdlet.SpfAlignment);
        Assert.Null(cmdlet.ReportingInterval);
        Assert.Null(cmdlet.DnsApiUrl);
        Assert.False(cmdlet.Publish.IsPresent);
        Assert.Equal(0, console.Remaining);
    }

    [Fact]
    public void StepByStepOffersSuppliedValuesAsDefaults() {
        var cmdlet = new CmdletNewDmarcRecord {
            Policy = "reject",
            SubPolicy = "quarantine",
            AggregateUri = "mailto:reports@example.com",
            Percent = 50,
            DkimAlignment = "s",
            ReportingInterval = 3600,
            DnsApiUrl = new Uri("https://dns.example.com/")
        };

        cmdlet.PromptForParameters(new ScriptedConsole("", "", "", "", "", "", "", "", "", "", "", "").Options);

        Assert.Equal("reject", cmdlet.Policy);
        Assert.Equal("quarantine", cmdlet.SubPolicy);
        Assert.Equal("mailto:reports@example.com", cmdlet.AggregateUri);
        Assert.Equal(50, cmdlet.Percent);
        Assert.Equal("s", cmdlet.DkimAlignment);
        Assert.Equal(3600, cmdlet.ReportingInterval);
        Assert.Equal(new Uri("https://dns.example.com/"), cmdlet.DnsApiUrl);
    }

    [Fact]
    public void StepByStepAsksAgainAfterInvalidAnswers() {
        var cmdlet = new CmdletNewDmarcRecord();
        var console = new ScriptedConsole(
            "3", "2", "mailto:a@example.com", "", "101", "25", "3", "2", "1", "daily", "86400",
            "example.com", "not a url", "mailto:dns@example.com", "https://dns.example.com/", "y");

        cmdlet.PromptForParameters(console.Options);

        Assert.Equal("reject", cmdlet.Policy);
        Assert.Equal("none", cmdlet.SubPolicy);
        Assert.Equal(25, cmdlet.Percent);
        Assert.Equal("s", cmdlet.DkimAlignment);
        Assert.Equal("r", cmdlet.SpfAlignment);
        Assert.Equal(86400, cmdlet.ReportingInterval);
        Assert.Equal(new Uri("https://dns.example.com/"), cmdlet.DnsApiUrl);
#if !NET8_0
        Assert.True(cmdlet.Publish.IsPresent);
#endif
        Assert.Equal(0, console.Remaining);
    }

    private sealed class ScriptedConsole : ILineConsole {
        private readonly Queue<string> _answers;

        public ScriptedConsole(params string[] answers) => _answers = new Queue<string>(answers);

        public int Remaining => _answers.Count;

        public InteractiveOptions Options => new() { Mode = InteractionMode.Line, LineConsole = this };

        public void Write(string text) { }

        public void WriteLine(string text) { }

        public string? ReadLine() => _answers.Dequeue();

        public string? ReadSecret() => throw new NotSupportedException();

        public int? Choose(string caption, string message, IReadOnlyList<string> choices, int defaultIndex) => null;
    }
}
