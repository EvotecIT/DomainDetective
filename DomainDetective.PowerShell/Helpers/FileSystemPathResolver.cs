using System;
using System.IO;
using System.Management.Automation;

namespace DomainDetective.PowerShell;

/// <summary>Resolves path parameters against the current PowerShell location, which can differ from the process directory.</summary>
internal static class FileSystemPathResolver {
    /// <summary>Resolves a path that may not exist yet. Absolute and blank values are returned unchanged.</summary>
    internal static string Resolve(PSCmdlet cmdlet, string path) {
        if (string.IsNullOrWhiteSpace(path)) {
            return path;
        }
        string root = Path.IsPathRooted(path) ? Path.GetPathRoot(path) ?? string.Empty : string.Empty;
        if (root.Length >= (Path.DirectorySeparatorChar == '\\' ? 3 : 1)) {
            return path;
        }
        string resolved = cmdlet.GetUnresolvedProviderPathFromPSPath(path);
        // A trailing separator marks a directory.
        bool isDirectory = path.EndsWith("/", StringComparison.Ordinal) || path.EndsWith("\\", StringComparison.Ordinal);
        return isDirectory ? resolved.TrimEnd('/', '\\') + Path.DirectorySeparatorChar : resolved;
    }

    /// <summary>Resolves an optional path parameter.</summary>
    internal static string? ResolveOptional(PSCmdlet cmdlet, string? path) => path == null ? null : Resolve(cmdlet, path);
}
