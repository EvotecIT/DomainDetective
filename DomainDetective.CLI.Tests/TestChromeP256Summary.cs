using Spectre.Console;

namespace DomainDetective.CLI.Tests;

// Swaps the global console, so it runs with the other console-capturing tests rather than beside them.
[Collection("HttpListener")]
public class TestChromeP256Summary {
    [Fact]
    public void WriteChromeP256Summary_LeadsWithTheAnswerAndGroupsAffectedDomainsByCa() {
        ChromeP256Summary summary = ChromeP256Exposure.Summarize(new[] {
            Site("a.example", ChromeP256Verdict.Affected, "Example Public ECC CA P-256", "AA11"),
            Site("b.example", ChromeP256Verdict.Affected, "Example Public ECC CA P-256", "AA11"),
            Site("storefront-checkout.example.com", ChromeP256Verdict.Affected, "Example Public ECC CA P-256", "AA11"),
            Site("customer-identity-portal.example.net", ChromeP256Verdict.Affected, "Example Public ECC CA P-256", "AA11"),
            Site("c.example", ChromeP256Verdict.NotAffected),
            Site("d.example", ChromeP256Verdict.NotEvaluated)
        });
        var previous = AnsiConsole.Console;
        using var output = new StringWriter();
        AnsiConsole.Console = AnsiConsole.Create(new AnsiConsoleSettings { Ansi = AnsiSupport.No, Out = new AnsiConsoleOutput(output) });
        AnsiConsole.Profile.Width = 80;
        try {
            CommandUtilities.WriteChromeP256Summary(summary);
        } finally { AnsiConsole.Console = previous; }

        string text = output.ToString();
        Assert.Contains("4 of 6 domains are served through a P-256 CA key", text);
        Assert.Contains("Example Public ECC CA P-256", text);
        Assert.Contains("a.example, b.example", text);
        // At 80 columns every domain stays on one line.
        string[] lines = text.Split('\n');
        Assert.All(new[] { "storefront-checkout.example.com", "customer-identity-portal.example.net" }, domain => Assert.Contains(lines, line => line.Contains(domain, StringComparison.Ordinal)));
        Assert.Contains("1 not affected (no P-256 CA key) · 1 without a complete chain", text);
    }

    private static ChromeP256Site Site(string domain, ChromeP256Verdict verdict, string? ca = null, string? thumbprint = null) => new() {
        Domain = domain, Verdict = verdict, CaName = ca, CaRole = ca == null ? null : "Intermediate", CaKey = ca == null ? null : "EC P-256",
        CaThumbprint = thumbprint, CaNotAfterUtc = ca == null ? null : new DateTime(2029, 2, 20, 0, 0, 0, DateTimeKind.Utc)
    };
}
