using DomainDetective;
using System.Threading;
using System.Threading.Tasks;

namespace DomainDetective.CLI;

/// <summary>
/// Settings for <see cref="TestNtpServerCommand"/>.
/// </summary>
internal sealed class TestNtpServerSettings {
    /// <summary>Custom NTP server to query.</summary>
    public string? Server { get; set; }

    /// <summary>Built-in server selection.</summary>
    public NtpServer? Builtin { get; set; }

    /// <summary>NTP port number.</summary>
    public int Port { get; set; } = 123;
}

/// <summary>
/// Queries an NTP server for clock offset.
/// </summary>
internal sealed class TestNtpServerCommand {
    /// <inheritdoc/>
    public async Task<int> ExecuteAsync(TestNtpServerSettings settings, CancellationToken cancellationToken) {
        var hc = new DomainHealthCheck();
        string host = !string.IsNullOrWhiteSpace(settings.Server)
            ? settings.Server!
            : (settings.Builtin ?? NtpServer.Pool).ToHost();
        await hc.TestNtpServer(host, settings.Port, cancellationToken);
        SecurityReportView.WriteCheck(DomainDetective.Views.Converters.Convert(hc.NtpAnalysis), host);
        return 0;
    }
}
