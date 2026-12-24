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
        var client = new RdapClient();
        var result = await client.QueryDomainAsync(settings.Domain, cancellationToken);
        if (result == null) {
            CliOutput.Error($"No RDAP data for {settings.Domain}.");
            return ExitCode.Failure;
        }
        CliHelpers.ShowPropertiesTable($"RDAP for {settings.Domain}", result, false);
        return ExitCode.Success;
    }
}
