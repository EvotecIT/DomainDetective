using DomainDetective.Reports.Console;
namespace DomainDetective.CLI;

using DomainDetective;
using System.Threading;
using System.Threading.Tasks;

/// <summary>
/// Settings for <see cref="TestRdapEntityCommand"/>.
/// </summary>
internal sealed class TestRdapEntitySettings {
    /// <summary>Entity handle.</summary>
    public string Handle { get; set; } = string.Empty;
}

/// <summary>
/// Queries RDAP information for an entity.
/// </summary>
internal sealed class TestRdapEntityCommand {
    /// <inheritdoc/>
    public async Task<int> ExecuteAsync(TestRdapEntitySettings settings, CancellationToken cancellationToken) {
        var client = new RdapClient();
        var result = await client.QueryEntityAsync(settings.Handle, cancellationToken);
        if (result == null) {
            CliOutput.Error($"No RDAP data for {settings.Handle}.");
            return ExitCode.Failure;
        }
        Terminal.Write(RdapConsoleView.Build(result));
        return ExitCode.Success;
    }
}
