using DomainDetective.Reports.Console;
namespace DomainDetective.CLI;

using DomainDetective;
using System.Threading;
using System.Threading.Tasks;

/// <summary>
/// Settings for <see cref="TestRdapIpCommand"/>.
/// </summary>
internal sealed class TestRdapIpSettings {
    /// <summary>IP address or range.</summary>
    public string Ip { get; set; } = string.Empty;
}

/// <summary>
/// Queries RDAP information for an IP network.
/// </summary>
internal sealed class TestRdapIpCommand {
    /// <inheritdoc/>
    public async Task<int> ExecuteAsync(TestRdapIpSettings settings, CancellationToken cancellationToken) {
        var client = new RdapClient();
        var result = await client.QueryIpAsync(settings.Ip, cancellationToken);
        if (result == null) {
            CliOutput.Error($"No RDAP data for {settings.Ip}.");
            return ExitCode.Failure;
        }
        Terminal.Write(RdapConsoleView.Build(result));
        return ExitCode.Success;
    }
}
