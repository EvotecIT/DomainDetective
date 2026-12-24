using System.Diagnostics.CodeAnalysis;

namespace DomainDetective.CLI;

/// <summary>
/// Settings for <see cref="AnalyzeDnsTunnelingCommand"/>.
/// </summary>
internal sealed class AnalyzeDnsTunnelingSettings {
    /// <summary>Domain to analyze.</summary>
    public string Domain { get; set; } = string.Empty;

    /// <summary>Log file containing DNS traffic.</summary>
    public FileInfo File { get; set; } = null!;

    /// <summary>Output JSON results.</summary>
    public bool Json { get; set; }
}

/// <summary>
/// Evaluates DNS tunneling logs for suspicious activity.
/// </summary>
internal sealed class AnalyzeDnsTunnelingCommand {
    [RequiresUnreferencedCode("Calls DomainDetective.CLI.CommandUtilities.AnalyzeDnsTunneling(String, String, Boolean)")]
    /// <inheritdoc/>
    public int Execute(AnalyzeDnsTunnelingSettings settings, CancellationToken cancellationToken) {
        var domain = CliHelpers.ToAscii(settings.Domain);
        CommandUtilities.AnalyzeDnsTunneling(domain, settings.File.FullName, settings.Json);
        return 0;
    }
}
