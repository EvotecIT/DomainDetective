using System.Diagnostics.CodeAnalysis;

namespace DomainDetective.CLI;

/// <summary>
/// Settings for <see cref="AnalyzeArcCommand"/>.
/// </summary>
internal sealed class AnalyzeArcSettings {
    /// <summary>Optional file containing the message header.</summary>
    public FileInfo? File { get; set; }

    /// <summary>Message header text.</summary>
    public string? Header { get; set; }

    /// <summary>Output JSON results.</summary>
    public bool Json { get; set; }
}

/// <summary>
/// Analyzes ARC headers within an email message.
/// </summary>
internal sealed class AnalyzeArcCommand {
    [RequiresDynamicCode("Calls DomainDetective.CLI.CommandUtilities.AnalyzeARC(FileInfo, String, Boolean)")]
    [RequiresUnreferencedCode("Calls DomainDetective.CLI.CommandUtilities.AnalyzeARC(FileInfo, String, Boolean)")]
    /// <inheritdoc/>
    public int Execute(AnalyzeArcSettings settings, CancellationToken cancellationToken) {
        CommandUtilities.AnalyzeARC(settings.File, settings.Header, settings.Json);
        return 0;
    }
}
