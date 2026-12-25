using System;
using System.IO;
using System.Management.Automation;

namespace DomainDetective.PowerShell;

/// <summary>
/// Shared helpers used by certificate inventory PowerShell cmdlets.
/// </summary>
internal static class CertificateInventoryCmdletHelpers {
    internal static string ResolveCacheDirectory(PSCmdlet cmdlet, string? configured) {
        if (!string.IsNullOrWhiteSpace(configured)) {
            return FileSystemPathResolver.Resolve(cmdlet, configured!);
        }

        return Path.Combine(Path.GetTempPath(), "DomainDetective", "cert-monitor");
    }

    internal static DateTimeOffset? ToUtc(DateTime? value) {
        if (!value.HasValue) {
            return null;
        }

        var dt = value.Value;
        if (dt.Kind == DateTimeKind.Unspecified) {
            dt = DateTime.SpecifyKind(dt, DateTimeKind.Utc);
        }

        return dt.ToUniversalTime();
    }
}
