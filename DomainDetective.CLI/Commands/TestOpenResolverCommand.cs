using System.Threading;
using System.Threading.Tasks;

namespace DomainDetective.CLI;

/// <summary>
/// Settings for <see cref="TestOpenResolverCommand"/>.
/// </summary>
internal sealed class TestOpenResolverSettings {
    /// <summary>DNS server to test.</summary>
    public string Server { get; set; } = string.Empty;

    /// <summary>DNS port number.</summary>
    public int Port { get; set; } = 53;
}

/// <summary>
/// Tests if a DNS server allows recursive queries.
/// </summary>
internal sealed class TestOpenResolverCommand {
    /// <inheritdoc/>
    public async Task<int> ExecuteAsync(TestOpenResolverSettings settings, CancellationToken cancellationToken) {
        var hc = new DomainHealthCheck();
        await hc.CheckOpenResolverHost(settings.Server, settings.Port, cancellationToken);
        CliHelpers.ShowPropertiesTable($"OPENRESOLVER for {settings.Server}", hc.OpenResolverAnalysis.ServerResults, false);
        return 0;
    }
}
