using System.Threading;
using System.Threading.Tasks;

namespace DomainDetective.CLI;

/// <summary>
/// Settings for <see cref="TestRpkiCommand"/>.
/// </summary>
internal sealed class TestRpkiSettings {
    /// <summary>Domain to query.</summary>
    public string Domain { get; set; } = string.Empty;
}

/// <summary>
/// Validates RPKI origins for domain IPs.
/// </summary>
internal sealed class TestRpkiCommand {
    /// <inheritdoc/>
    public async Task<int> ExecuteAsync(TestRpkiSettings settings, CancellationToken cancellationToken) {
        var hc = new DomainHealthCheck();
        await hc.VerifyRPKI(settings.Domain, cancellationToken);
        SecurityReportView.WriteCheck(DomainDetective.Views.Converters.Convert(hc.RpkiAnalysis), settings.Domain);
        return 0;
    }
}
