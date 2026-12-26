using System.Linq;
using System.Threading;
using System.Threading.Tasks;

namespace DomainDetective.CLI;

/// <summary>Settings for <see cref="TestTlsCiphersCommand"/>.</summary>
internal sealed class TestTlsCiphersSettings {
    /// <summary>Host name to check.</summary>
    public string Host { get; set; } = string.Empty;

    /// <summary>TLS port.</summary>
    public int Port { get; set; } = 443;
}

/// <summary>Lists the TLS versions and cipher suites that a server accepts.</summary>
internal sealed class TestTlsCiphersCommand {
    /// <inheritdoc/>
    public async Task<int> ExecuteAsync(TestTlsCiphersSettings settings, CancellationToken cancellationToken) {
        var analysis = new TlsCipherSuiteAnalysis();
        await analysis.Analyze(settings.Host, settings.Port, new InternalLogger(), cancellationToken);

        var table = new Table { RecordViewRows = 0 }.Column("Version").Column("Cipher suite").Column("Key exchange").Column("Rating").Column("Reason");
        foreach (TlsAcceptedCipherSuite suite in analysis.CipherSuites) {
            string style = suite.Strength switch {
                TlsCipherStrength.Insecure => "fail",
                TlsCipherStrength.Weak => "warn",
                TlsCipherStrength.Acceptable => "muted",
                _ => "ok"
            };
            table.Row(suite.Protocol, Markup.Escape(suite.Name), Markup.Escape(suite.KeyExchange ?? string.Empty),
                $"[{style}]{suite.Strength}[/]", Markup.Escape(suite.Reason ?? string.Empty));
        }
        string summary = analysis.CipherSuites.Count == 0 ? "No cipher suite was accepted."
            : $"{analysis.CipherSuites.Select(suite => suite.Id).Distinct().Count()} cipher suites in {string.Join(", ", analysis.Protocols)}.";
        if (!analysis.Complete) {
            summary += " The server did not answer clearly for every version, so there may be more.";
        }
        var note = TextBlock.FromMarkup($"[muted]{Markup.Escape(summary)}[/]");
        Terminal.Write(new Panel(analysis.CipherSuites.Count == 0 ? new Rows(note) : new Rows(table, note), Markup.Escape(analysis.Subject!)));
        return 0;
    }
}
