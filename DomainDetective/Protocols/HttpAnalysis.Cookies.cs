using System;
using System.Collections.Generic;
using System.Linq;
using System.Net.Http;

namespace DomainDetective;

/// <summary>The protections of a cookie that a website sets. The value is not kept.</summary>
public sealed class HttpCookie {
    /// <summary>Name of the cookie.</summary>
    public string Name { get; internal set; } = string.Empty;
    /// <summary>Whether browsers send it only over HTTPS.</summary>
    public bool Secure { get; internal set; }
    /// <summary>Whether scripts on the page cannot read it.</summary>
    public bool HttpOnly { get; internal set; }
    /// <summary>The <c>SameSite</c> value, or null when it is missing.</summary>
    public string? SameSite { get; internal set; }
}

public partial class HttpAnalysis {
    private static readonly string[] SessionNames = { "sess", "sid", "auth", "token", "jwt", "login" };

    /// <summary>Cookies set by the final response.</summary>
    public IReadOnlyList<HttpCookie> Cookies { get; private set; } = Array.Empty<HttpCookie>();

    internal void CheckCookies(HttpResponseMessage response, bool https, InternalLogger? logger) {
        if (!response.Headers.TryGetValues("Set-Cookie", out var headers)) { return; }
        var cookies = new List<HttpCookie>();
        var rejected = new HashSet<HttpCookie>();
        // Browsers store Secure cookies over plain HTTP only for the local computer.
        bool secureTransport = https || response.RequestMessage?.RequestUri?.IsLoopback == true;
        foreach (string header in headers) {
            string[] parts = header.Split(';');
            int equals = parts[0].IndexOf('=');
            string name = equals < 0 ? string.Empty : parts[0].Substring(0, equals).Trim();
            if (name.Length == 0) { continue; }
            var attributes = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            foreach (string part in parts.Skip(1)) {
                string[] pair = part.Split(new[] { '=' }, 2);
                // The last one counts when an attribute repeats (RFC 6265 section 5.3).
                attributes[pair[0].Trim()] = pair.Length == 2 ? pair[1].Trim() : string.Empty;
            }
            // Deleting a cookie needs no protection. Browsers ignore a Max-Age that is not a number.
            if (attributes.TryGetValue("Max-Age", out string? age) && IsNumber(age) ? age[0] == '-' || age.All(static digit => digit == '0')
                : attributes.TryGetValue("Expires", out string? expires) && DateTimeOffset.TryParse(expires, System.Globalization.CultureInfo.InvariantCulture, System.Globalization.DateTimeStyles.AssumeUniversal, out var end) && end < DateTimeOffset.UtcNow) {
                continue;
            }
            var cookie = new HttpCookie {
                Name = name,
                Secure = attributes.ContainsKey("Secure"),
                HttpOnly = attributes.ContainsKey("HttpOnly"),
                SameSite = attributes.TryGetValue("SameSite", out string? sameSite) && sameSite.Length > 0 ? sameSite : null
            };
            cookies.Add(cookie);
            bool host = name.StartsWith("__Host-", StringComparison.OrdinalIgnoreCase);
            bool secureNeeded = host || name.StartsWith("__Secure-", StringComparison.OrdinalIgnoreCase) || "None".Equals(cookie.SameSite, StringComparison.OrdinalIgnoreCase);
            if (secureNeeded && !cookie.Secure || cookie.Secure && !secureTransport
                || host && (attributes.TryGetValue("Domain", out string? domain) && domain.Length > 0 || !attributes.TryGetValue("Path", out string? path) || path != "/")) {
                rejected.Add(cookie);
            }
        }
        Cookies = cookies;
        if (rejected.Count > 0) {
            logger?.WriteWarningCode(HttpCodes.CookieRejected, "Browsers reject these cookies because their attributes do not fit their name, SameSite=None or a connection without HTTPS: {0}", List(rejected.Select(static cookie => cookie.Name)));
        }
        string[] insecure = cookies.Where(cookie => !cookie.Secure && !rejected.Contains(cookie)).Select(static cookie => cookie.Name).ToArray();
        if (https && insecure.Length > 0) {
            logger?.WriteWarningCode(HttpCodes.CookieNotSecure, "Cookies without Secure are also sent over plain HTTP: {0}", List(insecure));
        }
        // Scripts must be able to read a CSRF token, and other cookies are often meant for them.
        string[] readable = cookies.Where(cookie => !cookie.HttpOnly && !rejected.Contains(cookie) && LooksLikeSession(cookie.Name)).Select(static cookie => cookie.Name).ToArray();
        if (readable.Length > 0) {
            logger?.WriteWarningCode(HttpCodes.CookieNotHttpOnly, "Scripts can read cookies that look like a login session: {0}", List(readable));
        }

        static string List(IEnumerable<string> names) => string.Join(", ", names.Distinct(StringComparer.Ordinal));
    }

    private static bool IsNumber(string text) {
        string digits = text.StartsWith("-", StringComparison.Ordinal) ? text.Substring(1) : text;
        return digits.Length > 0 && digits.All(static digit => digit is >= '0' and <= '9');
    }

    private static bool LooksLikeSession(string name) =>
        name.IndexOf("csrf", StringComparison.OrdinalIgnoreCase) < 0 && name.IndexOf("xsrf", StringComparison.OrdinalIgnoreCase) < 0
        && SessionNames.Any(part => name.IndexOf(part, StringComparison.OrdinalIgnoreCase) >= 0);
}
