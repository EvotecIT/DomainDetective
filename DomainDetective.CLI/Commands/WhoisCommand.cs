using DomainDetective.Reports.Console;
using System.Text.Json;
using System.Threading;

namespace DomainDetective.CLI;

/// <summary>
/// Settings used by <see cref="WhoisCommand"/>.
/// </summary>
internal sealed class WhoisSettings {
    /// <summary>Domain name to query.</summary>
    public string Domain { get; set; } = string.Empty;

    /// <summary>Optional directory for snapshot storage.</summary>
    public DirectoryInfo? SnapshotPath { get; set; }

    /// <summary>Show differences to previous snapshot.</summary>
    public bool Diff { get; set; }
}

/// <summary>
/// Retrieves WHOIS information for a domain.
/// </summary>
internal sealed class WhoisCommand {
    /// <inheritdoc/>
    public async Task<int> ExecuteAsync(WhoisSettings settings, CancellationToken cancellationToken) {
        var analysis = new WhoisAnalysis { SnapshotDirectory = settings.SnapshotPath?.FullName };
        var domain = CliHelpers.ToAscii(settings.Domain);
        await analysis.QueryWhoisServer(domain, cancellationToken);
        IEnumerable<string>? changes = null;
        if (settings.Diff && settings.SnapshotPath != null) {
            changes = analysis.GetWhoisChanges();
        }
        if (settings.SnapshotPath != null) {
            analysis.SaveSnapshot();
        }
        Terminal.Write(LookupConsoleView.Build(DomainDetective.Views.Converters.Convert(analysis)));
        if (changes != null && changes.Any()) {
            CliOutput.Line("Changes since last snapshot:");
            foreach (var line in changes) {
                Console.WriteLine(line);
            }
        }
        return 0;
    }
}
