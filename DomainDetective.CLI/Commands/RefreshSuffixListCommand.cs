using System.IO;
using System.Threading.Tasks;

namespace DomainDetective.CLI;

/// <summary>
/// Settings for <see cref="RefreshSuffixListCommand"/>.
/// </summary>
internal sealed class RefreshSuffixListSettings {
    /// <summary>Force refresh even if cache is valid.</summary>
    public bool Force { get; set; }

    /// <summary>Optional cache directory.</summary>
    public DirectoryInfo? CacheDirectory { get; set; }
}

/// <summary>
/// Downloads the latest public suffix list.
/// </summary>
internal sealed class RefreshSuffixListCommand {
    /// <inheritdoc/>
    public async Task<int> ExecuteAsync(RefreshSuffixListSettings settings, CancellationToken cancellationToken) {
        var hc = new DomainHealthCheck();
        if (settings.CacheDirectory != null) {
            hc.CacheDirectory = settings.CacheDirectory.FullName;
        }
        await hc.RefreshPublicSuffixListAsync(force: settings.Force).WaitAsync(cancellationToken);
        CliOutput.Success("Public suffix list is up to date.");
        return 0;
    }
}
