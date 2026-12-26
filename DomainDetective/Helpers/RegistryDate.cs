using System;
using System.Globalization;

namespace DomainDetective.Helpers;

/// <summary>Reads dates as domain registries write them.</summary>
internal static class RegistryDate {
    private static readonly string[] _registryFormats = {
        "d.M.yyyy", "d.M.yyyy H:mm", "d.M.yyyy H:mm:ss", "d/M/yyyy", "d/M/yyyy H:mm", "d/M/yyyy H:mm:ss", "yyyyMMdd"
    };

    /// <summary>Parses a date as UTC. Registries put the day first in dotted and slashed dates, which the invariant culture would read as the month.</summary>
    internal static bool TryParse(string? value, out DateTimeOffset date) {
        const DateTimeStyles styles = DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal | DateTimeStyles.AllowWhiteSpaces;
        value = value?.Trim().TrimEnd('.');
        return DateTimeOffset.TryParseExact(value, _registryFormats, CultureInfo.InvariantCulture, styles, out date) ||
               DateTimeOffset.TryParse(value, CultureInfo.InvariantCulture, styles, out date);
    }
}
