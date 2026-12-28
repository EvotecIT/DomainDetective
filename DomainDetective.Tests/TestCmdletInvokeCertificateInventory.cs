#if !NET472
using System;
using System.Linq;
using DomainDetective.PowerShell;
using Pwsh = System.Management.Automation.PowerShell;

namespace DomainDetective.Tests;

public sealed class TestCmdletInvokeCertificateInventory {
    [Fact]
    public void GetWarningTargetDecisionBuckets_ReturnsOnlyWarningSeverityEntries() {
        IReadOnlyList<TargetDecisionSummaryEntry> result = CmdletInvokeCertificateInventory.GetWarningTargetDecisionBuckets(new[] {
            new TargetDecisionSummaryEntry {
                Stage = "additional-endpoints",
                Action = "rejected",
                Reason = "unsupported-scheme",
                Severity = "warning",
                Count = 1
            },
            new TargetDecisionSummaryEntry {
                Stage = "target-limit",
                Action = "pruned",
                Reason = "max-targets",
                Severity = "informational",
                Count = 2
            }
        });

        TargetDecisionSummaryEntry warning = Assert.Single(result);
        Assert.Equal("unsupported-scheme", warning.Reason);
    }

    [Fact]
    public void FormatWarningTargetDecisionBucket_IncludesRecommendedAction() {
        string message = CmdletInvokeCertificateInventory.FormatWarningTargetDecisionBucket(new TargetDecisionSummaryEntry {
            Stage = "additional-endpoints",
            Action = "rejected",
            Reason = "unsupported-scheme",
            Severity = "warning",
            Count = 3,
            RecommendedAction = "Use a supported HTTPS or mail endpoint scheme."
        });

        Assert.Contains("additional-endpoints/rejected/unsupported-scheme", message, StringComparison.Ordinal);
        Assert.Contains("affected 3 item(s)", message, StringComparison.Ordinal);
        Assert.Contains("Use a supported HTTPS or mail endpoint scheme.", message, StringComparison.Ordinal);
    }

    [Fact]
    public void InvokeDdCertificateInventory_EmitsWarningTargetDecisionMessagesWithoutStrictMode() {
        using var ps = Pwsh.Create();
        ps.AddCommand("Import-Module").AddArgument(typeof(CmdletInvokeCertificateInventory).Assembly.Location).Invoke();
        ps.Commands.Clear();
        ps.AddCommand("Invoke-DDCertificateInventory")
            .AddParameter("DomainName", "example.com")
            .AddParameter("NoApexHttps")
            .AddParameter("NoWwwHttps")
            .AddParameter("DisableMxDiscovery")
            .AddParameter("DisableSmtpStartTls")
            .AddParameter("DisableSubmissionStartTls")
            .AddParameter("NoPersist")
            .AddParameter("Endpoint", "ftp://example.com");

        var results = ps.Invoke();

        Assert.Empty(ps.Streams.Error);
        Assert.Single(results);
        Assert.Contains(
            ps.Streams.Warning.Select(static record => record.Message),
            static warning => warning.Contains("Target decision warning:", StringComparison.Ordinal));
    }

    [Fact]
    public void InvokeDdCertificateInventory_ThrowsWhenWarningTargetDecisionsPresentInStrictMode() {
        using var ps = Pwsh.Create();
        ps.AddCommand("Import-Module").AddArgument(typeof(CmdletInvokeCertificateInventory).Assembly.Location).Invoke();
        ps.Commands.Clear();
        ps.AddCommand("Invoke-DDCertificateInventory")
            .AddParameter("DomainName", "example.com")
            .AddParameter("NoApexHttps")
            .AddParameter("NoWwwHttps")
            .AddParameter("DisableMxDiscovery")
            .AddParameter("DisableSmtpStartTls")
            .AddParameter("DisableSubmissionStartTls")
            .AddParameter("NoPersist")
            .AddParameter("FailOnWarningTargetDecisions")
            .AddParameter("Endpoint", "ftp://example.com");

        var exception = Assert.Throws<System.Management.Automation.CmdletInvocationException>(() => ps.Invoke());

        Assert.Contains("Warning-level target decisions detected", exception.Message, StringComparison.Ordinal);
        Assert.NotNull(exception.InnerException);
        Assert.Contains("Warning-level target decisions detected", exception.InnerException!.Message, StringComparison.Ordinal);
        Assert.Contains(
            ps.Streams.Warning.Select(static record => record.Message),
            static warning => warning.Contains("Target decision warning:", StringComparison.Ordinal));
    }

}
#endif
