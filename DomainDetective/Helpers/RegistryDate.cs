using System;
using System.Globalization;

namespace DomainDetective.Helpers;

/// <summary>Reads dates as domain registries write them.</summary>
internal static class RegistryDate {
    private static readonly string[] _dottedFormats = { "d.M.yyyy", "d.M.yyyy H:mm", "d.M.yyyy H:mm:ss" };

    /// <summary>Parses a date as UTC. Dotted dates put the day first, which the invariant culture would read as the month.</summary>
    internal static bool TryParse(string? value, out DateTimeOffset date) {
        const DateTimeStyles styles = DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal | DateTimeStyles.AllowWhiteSpaces;
        return DateTimeOffset.TryParseExact(value, _dottedFormats, CultureInfo.InvariantCulture, styles, out date) ||
               DateTimeOffset.TryParse(value, CultureInfo.InvariantCulture, styles, out date);
    }
}
