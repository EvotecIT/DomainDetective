using DomainDetective.Reports.Console;
using System.Threading;
using System.Threading.Tasks;

namespace DomainDetective.CLI;

/// <summary>
/// Settings for <see cref="TestRdapCommand"/>.
/// </summary>
internal sealed class TestRdapSettings {
    /// <summary>Domain to query.</summary>
    public string Domain { get; set; } = string.Empty;
}

/// <summary>
/// Queries RDAP registration information.
/// </summary>
internal sealed class TestRdapCommand {
    /// <inheritdoc/>
    public async Task<int> ExecuteAsync(TestRdapSettings settings, CancellationToken cancellationToken) {
        RdapAnalysis analysis = CliDataSources.Prepare(new RdapAnalysis());
        await analysis.Analyze(settings.Domain, cancellationToken: cancellationToken);
        if (analysis.DomainData == null) {
            CliOutput.Error($"No RDAP data for {settings.Domain}.");
            return ExitCode.Failure;
        }
        Terminal.Write(LookupConsoleView.Build(DomainDetective.Views.Converters.Convert(analysis)));
        return ExitCode.Success;
    }
}
