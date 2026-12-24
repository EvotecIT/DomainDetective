using System.Diagnostics.CodeAnalysis;

namespace DomainDetective.CLI;

/// <summary>Settings for <see cref="ImportDmarcForensicCommand"/>.</summary>
internal sealed class ImportDmarcForensicSettings {
    /// <summary>Path to zipped forensic report.</summary>
    public string File { get; set; } = string.Empty;

    /// <summary>Output JSON results.</summary>
    public bool Json { get; set; }
}

/// <summary>Imports DMARC forensic reports from a zip archive.</summary>
internal sealed class ImportDmarcForensicCommand {
    [RequiresUnreferencedCode("Calls System.Text.Json.JsonSerializer.Serialize<T>(T, JsonSerializerOptions)")]
    [RequiresDynamicCode("Calls System.Text.Json.JsonSerializer.Serialize<T>(T, JsonSerializerOptions)")]
    /// <inheritdoc/>
    public int Execute(ImportDmarcForensicSettings settings, CancellationToken cancellationToken) {
        CommandUtilities.ImportDmarcForensic(settings.File, settings.Json);
        return 0;
    }
}
