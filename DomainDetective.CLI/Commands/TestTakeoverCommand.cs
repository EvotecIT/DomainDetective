using System.Threading;
using System.Threading.Tasks;

namespace DomainDetective.CLI;

/// <summary>Settings for <see cref="TestTakeoverCommand"/>.</summary>
internal sealed class TestTakeoverSettings {
    /// <summary>Name to check.</summary>
    public string Name { get; set; } = string.Empty;
}

/// <summary>Checks whether others can take over a name through its CNAME.</summary>
internal sealed class TestTakeoverCommand {
    /// <inheritdoc/>
    public async Task<int> ExecuteAsync(TestTakeoverSettings settings, CancellationToken cancellationToken) {
        using var healthCheck = new DomainHealthCheck();
        await healthCheck.VerifyTakeoverCname(settings.Name, cancellationToken);
        TakeoverCnameAnalysis analysis = healthCheck.TakeoverCnameAnalysis;

        string verdict = analysis.Status switch {
            TakeoverStatus.Unclaimed => "[fail]Others can take over this name.[/]",
            TakeoverStatus.InUse => "[ok]The name is in use.[/]",
            TakeoverStatus.Unknown => "[warn]Check by hand whether the name at the provider is still yours.[/]",
            _ => "[ok]No CNAME to a provider where anyone can use a free name.[/]"
        };
        var rows = new Rows(TextBlock.FromMarkup(verdict));
        if (!string.IsNullOrEmpty(analysis.Target)) {
            rows.Add(TextBlock.FromMarkup($"[muted]CNAME[/] {Markup.Escape(analysis.Target!)}"));
        }
        if (!string.IsNullOrEmpty(analysis.Evidence)) {
            rows.Add(TextBlock.FromMarkup($"[muted]{Markup.Escape(analysis.Evidence!)}[/]"));
        }
        Terminal.Write(new Panel(rows, Markup.Escape(settings.Name)));
        return 0;
    }
}
