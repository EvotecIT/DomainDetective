using DomainDetective.Reports.Console;
namespace DomainDetective.CLI;

using DomainDetective;
using System.Threading;
using System.Threading.Tasks;

/// <summary>
/// Settings for <see cref="TestRdapAsCommand"/>.
/// </summary>
internal sealed class TestRdapAsSettings {
    /// <summary>Autonomous system number.</summary>
    public string Asn { get; set; } = string.Empty;
}

/// <summary>
/// Queries RDAP information for an autonomous system.
/// </summary>
internal sealed class TestRdapAsCommand {
    /// <inheritdoc/>
    public async Task<int> ExecuteAsync(TestRdapAsSettings settings, CancellationToken cancellationToken) {
        var client = new RdapClient();
        var result = await client.QueryAutnumAsync(settings.Asn, cancellationToken);
        if (result == null) {
            CliOutput.Error($"No RDAP data for {settings.Asn}.");
            return ExitCode.Failure;
        }
        Terminal.Write(RdapConsoleView.Build(result));
        return ExitCode.Success;
    }
}
