using System.Linq;
using System.Text.RegularExpressions;
using Spectre.Console;

namespace DomainDetective.CLI.Tests;

// Swaps the global console, so it runs with the other console-capturing tests rather than beside them.
[Collection("HttpListener")]
public class TestRenewalCadenceSummary {
    private static readonly DateTimeOffset Now = new(2026, 12, 8, 0, 0, 0, TimeSpan.Zero);

    [Fact]
    public void WriteRenewalCadenceSummary_LeadsWithTheAnswerAndGroupsManualSeriesByIssuer() {
        var issuances = Series("www.contoso.example", "contoso.example", "O=DigiCert Inc", 365, 397, 4)
            .Concat(Series("customer-identity-portal.contoso.example", "contoso.example", "O=DigiCert Inc", 362, 397, 4))
            .Concat(Series("mail.fabrikam.example", "fabrikam.example", "O=Sectigo Limited", 190, 200, 4))
            .Concat(Series("api.fabrikam.example", "fabrikam.example", "O=Let's Encrypt", 60, 90, 6));
        CertificateRenewalSummary summary = CertificateRenewalSummary.Summarize(CertificateRenewalCadenceAnalyzer.Analyze(issuances, Now), Now);
        var previous = AnsiConsole.Console;
        using var output = new StringWriter();
        AnsiConsole.Console = AnsiConsole.Create(new AnsiConsoleSettings { Ansi = AnsiSupport.No, Out = new AnsiConsoleOutput(output) });
        AnsiConsole.Profile.Width = 80;
        try {
            CommandUtilities.WriteRenewalCadenceSummary(summary);
        } finally { AnsiConsole.Console = previous; }

        // Some hosts still emit style codes; the assertions are about the words and where lines break.
        string text = Regex.Replace(output.ToString(), @"\x1b\[[0-9;]*m", string.Empty);
        string[] lines = text.Split('\n');
        Assert.Contains("3 of 4 certificate series are renewed by hand", text);
        Assert.Contains(lines, line => line.Contains("DigiCert · 2 series renewed by hand", StringComparison.Ordinal));
        Assert.Contains(lines, line => line.Contains("contoso.example · every 365 days · expires 2027-12-30", StringComparison.Ordinal));
        // At 80 columns every name stays on one line.
        Assert.Contains(lines, line => line.Contains("customer-identity-portal.contoso.example", StringComparison.Ordinal));
        Assert.Contains("By domain: contoso.example 2 · fabrikam.example 1", text);
        Assert.Contains("1 renewed automatically", text);
    }

    private static IEnumerable<CertificateIssuance> Series(string name, string domain, string issuer, int intervalDays, int validityDays, int count)
        => Enumerable.Range(0, count).Select(index => new CertificateIssuance {
            Name = name, Domain = domain, Issuer = issuer,
            NotBeforeUtc = Now.AddDays(-10 - index * intervalDays),
            NotAfterUtc = Now.AddDays(-10 - index * intervalDays + validityDays)
        });
}
