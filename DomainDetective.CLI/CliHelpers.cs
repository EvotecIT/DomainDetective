using System.Globalization;
using DomainDetective.Helpers;

namespace DomainDetective.CLI;

internal static partial class CliHelpers {
    private static readonly IdnMapping Idn = new();

    /// <summary>The ASCII form of a domain, or the text as given when it is not a valid name.</summary>
    internal static string ToAscii(string? domain) {
        if (string.IsNullOrWhiteSpace(domain)) {
            return domain ?? string.Empty;
        }
        try {
            return DomainHelper.ValidateIdn(domain);
        } catch (ArgumentException) {
            return domain;
        }
    }

    internal static string ToUnicode(string text) {
        if (!text.Contains("xn--", StringComparison.OrdinalIgnoreCase)) {
            return text;
        }
        try {
            return Idn.GetUnicode(text);
        } catch (ArgumentException) {
            return text;
        }
    }
}
