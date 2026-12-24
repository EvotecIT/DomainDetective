using System;
using System.Collections.Generic;
using System.IO;

namespace DomainDetective.Reports;

public static class ReportPathHelper
{
    private static string GetExtension(ReportFormat format)
    {
        return format switch
        {
            ReportFormat.Html => ".html",
            ReportFormat.Word => ".docx",
            ReportFormat.Excel => ".xlsx",
            ReportFormat.Pdf => ".pdf",
            ReportFormat.Json => ".json",
            ReportFormat.Markdown => ".md",
            ReportFormat.MarkdownHtml => ".html",
            _ => ".html"
        };
    }

    /// <summary>Tells whether a path names a file rather than a directory to place generated names in.</summary>
    public static bool IsFilePath(string path) =>
        !Directory.Exists(path) && Path.HasExtension(path)
        && !path.EndsWith(Path.DirectorySeparatorChar.ToString()) && !path.EndsWith(Path.AltDirectorySeparatorChar.ToString());

    /// <summary>Resolves the output file. A path that can't be used throws instead of placing the report elsewhere.</summary>
    public static string ResolveOutputPath(string? explicitPath, string? defaultOutputDirectory, string subject, ReportFormat format)
    {
        if (string.IsNullOrWhiteSpace(explicitPath))
        {
            return GenerateDefaultPath(subject, format, defaultOutputDirectory);
        }
        if (!IsFilePath(explicitPath!))
        {
            return GenerateDefaultPath(subject, format, explicitPath);
        }
        EnsureParentDirectoryExists(explicitPath);
        return explicitPath!;
    }

    public static string ResolveOutputPathForFormat(string? explicitPath, string? defaultOutputDirectory, string subject, ReportFormat format, IReadOnlyList<ReportFormat>? allFormats = null)
    {
        // MarkdownHtml also writes a Markdown sidecar. Give both artifacts their own stem in a batch.
        if (format == ReportFormat.MarkdownHtml && allFormats != null && allFormats.Count > 1) {
            string path = ResolveOutputPathForFormat(explicitPath, defaultOutputDirectory, subject, format);
            return Path.Combine(Path.GetDirectoryName(path) ?? string.Empty,
                Path.GetFileNameWithoutExtension(path) + ".markdown.html");
        }
        if (!string.IsNullOrWhiteSpace(explicitPath) && IsFilePath(explicitPath!))
        {
            bool severalFormats = allFormats != null && allFormats.Count > 1;
            if (severalFormats || !string.Equals(Path.GetExtension(explicitPath), GetExtension(format), StringComparison.OrdinalIgnoreCase))
            {
                var directory = Path.GetDirectoryName(explicitPath);
                explicitPath = Path.Combine(string.IsNullOrEmpty(directory) ? "." : directory!,
                    Path.GetFileNameWithoutExtension(explicitPath) + GetExtension(format));
            }
            EnsureParentDirectoryExists(explicitPath);
            return explicitPath!;
        }
        return ResolveOutputPath(explicitPath, defaultOutputDirectory, subject, format);
    }

    public static void EnsureParentDirectoryExists(string? path)
    {
        if (string.IsNullOrWhiteSpace(path))
        {
            return;
        }

        try
        {
            var directory = Path.GetDirectoryName(path);
            if (!string.IsNullOrWhiteSpace(directory))
            {
                Directory.CreateDirectory(directory);
            }
        }
        catch
        {
            // Best-effort only. Callers can still handle write failures.
        }
    }

    /// <summary>Returns a subject as it appears in a generated file name.</summary>
    public static string GetSafeFileName(string? subject)
    {
        var safe = (subject ?? "domain").Replace('.', '_');
        foreach (char invalid in "<>:\"/\\|?*")
        {
            safe = safe.Replace(invalid, '_');
        }
        return safe;
    }

    public static string GenerateDefaultPath(string subject, ReportFormat format, string? outputDirectory)
    {
        var ts = DateTime.Now.ToString("yyyyMMdd_HHmmss");
        var safe = GetSafeFileName(subject);
        var ext = GetExtension(format).TrimStart('.');
        var file = $"{safe}_{ts}.{ext}";
        if (string.IsNullOrWhiteSpace(outputDirectory))
        {
            return file;
        }
        Directory.CreateDirectory(outputDirectory!);
        return Path.Combine(outputDirectory!, file);
    }
}
