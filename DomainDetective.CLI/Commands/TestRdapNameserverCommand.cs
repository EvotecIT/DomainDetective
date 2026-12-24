using DomainDetective.Reports.Console;
namespace DomainDetective.CLI;

using DomainDetective;
using System.Threading;
using System.Threading.Tasks;

/// <summary>
/// Settings for <see cref="TestRdapNameserverCommand"/>.
/// </summary>
internal sealed class TestRdapNameserverSettings {
    /// <summary>Nameserver host name.</summary>
    public string Host { get; set; } = string.Empty;
}

/// <summary>
/// Queries RDAP information for a nameserver.
/// </summary>
internal sealed class TestRdapNameserverCommand {
    /// <inheritdoc/>
    public async Task<int> ExecuteAsync(TestRdapNameserverSettings settings, CancellationToken cancellationToken) {
        var client = new RdapClient();
        var result = await client.QueryNameserverAsync(settings.Host, cancellationToken);
        if (result == null) {
            CliOutput.Error($"No RDAP data for {settings.Host}.");
            return ExitCode.Failure;
        }
        Terminal.Write(RdapConsoleView.Build(result));
        return ExitCode.Success;
    }
}
