using System.Linq;
using System;
using System.Collections.Generic;
using System.Net.Http;
using System.Text.RegularExpressions;

namespace DomainDetective {
    public partial class HttpAnalysis {
        private static void CaptureNamedHeaders(HttpResponseMessage response, IEnumerable<string> names, Dictionary<string, string> target) {
            if (response == null || names == null || target == null) {
                return;
            }

            foreach (var name in names) {
                try {
                    if (string.IsNullOrWhiteSpace(name)) {
                        continue;
                    }

                    if (response.Headers.TryGetValues(name, out var values) ||
                        response.Content.Headers.TryGetValues(name, out values)) {
                        target[name] = string.Join(",", values);
                    }
                } catch {
                }
            }
        }

        private string? _hstsProblem;

        private void ParseHsts(string headerValue) {
            HstsMaxAge = null;
            HstsIncludesSubDomains = false;
            HstsPreloadDirectivePresent = false;
            UnknownHstsDirectives = new List<string>();
            _hstsProblem = null;
            if (string.IsNullOrEmpty(headerValue)) {
                return;
            }

            var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (var part in headerValue.Split(';')) {
                var trimmed = part.Trim();
                if (trimmed.Length == 0) continue;
                int equals = trimmed.IndexOf('=');
                string name = equals < 0 ? trimmed : trimmed.Substring(0, equals).Trim();
                if (!seen.Add(name)) {
                    _hstsProblem ??= $"it repeats {name}";
                    continue;
                }
                if (name.Equals("max-age", StringComparison.OrdinalIgnoreCase)) {
                    // The value may be quoted, and it may be larger than any number we can hold.
                    string value = equals < 0 ? string.Empty : trimmed.Substring(equals + 1).Trim();
                    if (value.Length > 2 && value[0] == '"' && value[value.Length - 1] == '"') value = value.Substring(1, value.Length - 2);
                    if (value.Length > 0 && value.All(static c => c is >= '0' and <= '9')) {
                        HstsMaxAge = int.TryParse(value, out var seconds) ? seconds : int.MaxValue;
                    } else {
                        UnknownHstsDirectives.Add(trimmed);
                    }
                } else if (trimmed.Equals("includesubdomains", StringComparison.OrdinalIgnoreCase)) {
                    HstsIncludesSubDomains = true;
                } else if (trimmed.Equals("preload", StringComparison.OrdinalIgnoreCase)) {
                    HstsPreloadDirectivePresent = true;
                } else {
                    UnknownHstsDirectives.Add(trimmed);
                }
            }

            if (HstsMaxAge == null) _hstsProblem ??= "it has no valid max-age";
            HstsTooShort = HstsMaxAge.HasValue && HstsMaxAge.Value < 10886400;
            HstsPreloadEligible = _hstsProblem == null &&
                                  HstsPreloadDirectivePresent &&
                                  HstsIncludesSubDomains &&
                                  HstsMaxAge.HasValue &&
                                  HstsMaxAge.Value >= 31536000;
        }

        // A structured field (RFC 8941) that may carry parameters, such as require-corp; report-to="endpoint". Browsers ignore a
        // value they cannot parse.
        private static readonly Regex _isolatingEmbedderPolicy = new(
            @"^(require-corp|credentialless)(; *[a-z*][a-z0-9_.*-]*(=(""([ !#-\[\]-~]|\\[""\\])*""|[A-Za-z*][A-Za-z0-9:/!#$%&'*+.^_`|~-]*|-?[0-9]+(\.[0-9]+)?|\?[01]|:[A-Za-z0-9+/=]*:))?)*$",
            RegexOptions.CultureInvariant, TimeSpan.FromSeconds(1));

        private static bool IsolatesEmbedder(string? policy) => _isolatingEmbedderPolicy.IsMatch((policy ?? string.Empty).Trim());

        private void ParseContentSecurityPolicy(string headerValue) {
            CspUnsafeDirectives = false;
            CspFrameAncestorsPresent = false;
            if (string.IsNullOrEmpty(headerValue)) {
                return;
            }

            // Several headers, or a comma, give several policies. The browser applies all of them.
            var policies = headerValue.Split(',').Select(ParseCspPolicy).Where(static policy => policy.Count > 0).ToList();
            CspFrameAncestorsPresent = policies.Any(static policy => policy.ContainsKey("frame-ancestors"));
            CspUnsafeDirectives = policies.Any(policy => policy.Any(directive => AllowsUnsafeCode(directive.Value, AppliesToStyles(policy, directive.Key))
                && !policies.Any(other => !ReferenceEquals(other, policy) && ForbidsUnsafeCode(other, directive.Key, AppliesToStyles(policy, directive.Key)))));
        }

        private static Dictionary<string, string[]> ParseCspPolicy(string policy) {
            var directives = new Dictionary<string, string[]>(StringComparer.OrdinalIgnoreCase);
            foreach (var part in policy.Split(';')) {
                var words = part.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
                // Only the first directive of a name counts.
                if (words.Length > 0 && !directives.ContainsKey(words[0])) {
                    directives[words[0]] = words.Skip(1).ToArray();
                }
            }
            return directives;
        }

        private static readonly Regex _nonceOrHash = new("^'(nonce|sha256|sha384|sha512)-[A-Za-z0-9+/_-]+={0,2}'$",
            RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, TimeSpan.FromSeconds(1));

        // default-src also covers styles unless the policy has a directive for them.
        private static bool AppliesToStyles(Dictionary<string, string[]> policy, string directive) =>
            directive.StartsWith("style-src", StringComparison.OrdinalIgnoreCase)
            || directive.Equals("default-src", StringComparison.OrdinalIgnoreCase) && !policy.ContainsKey("style-src");

        private static bool AllowsUnsafeCode(string[] sources, bool styles) {
            static bool Is(string source, string value) => source.Equals(value, StringComparison.OrdinalIgnoreCase);
            if (sources.Any(static source => Is(source, "'unsafe-eval'"))) return true;
            // Browsers ignore 'unsafe-inline' next to a nonce, a hash or, for scripts only, 'strict-dynamic'; it is there for old browsers.
            return sources.Any(static source => Is(source, "'unsafe-inline'"))
                && !sources.Any(source => _nonceOrHash.IsMatch(source) || !styles && Is(source, "'strict-dynamic'"));
        }

        private static bool ForbidsUnsafeCode(Dictionary<string, string[]> policy, string directive, bool styles) {
            string general = directive.StartsWith("script-src-", StringComparison.OrdinalIgnoreCase) ? "script-src"
                : directive.StartsWith("style-src-", StringComparison.OrdinalIgnoreCase) ? "style-src" : directive;
            return (policy.TryGetValue(directive, out var sources) || policy.TryGetValue(general, out sources) || policy.TryGetValue("default-src", out sources))
                && !AllowsUnsafeCode(sources, styles);
        }

        private void ParseExpectCt(string headerValue) {
            ExpectCtMaxAge = null;
            ExpectCtReportUri = null;
            if (string.IsNullOrEmpty(headerValue)) {
                return;
            }

            var parts = headerValue.Split(',');
            foreach (var part in parts) {
                var trimmed = part.Trim();
                if (trimmed.StartsWith("max-age=", StringComparison.OrdinalIgnoreCase)) {
                    var value = trimmed.Substring(8);
                    if (int.TryParse(value, out var ma)) {
                        ExpectCtMaxAge = ma;
                    }
                } else if (trimmed.StartsWith("report-uri=", StringComparison.OrdinalIgnoreCase)) {
                    var value = trimmed.Substring(11).Trim('"');
                    if (!string.IsNullOrEmpty(value)) {
                        ExpectCtReportUri = value;
                    }
                }
            }
        }

        private bool _permissionsPolicyMissesValue;

        private void ParsePermissionsPolicy(string headerValue) {
            PermissionsPolicyPresent = false;
            _permissionsPolicyMissesValue = false;
            PermissionsPolicy.Clear();
            if (string.IsNullOrEmpty(headerValue)) {
                return;
            }

            PermissionsPolicyPresent = true;
            var parts = headerValue.Split(',');
            foreach (var part in parts) {
                var trimmed = part.Trim();
                var eqIndex = trimmed.IndexOf('=');
                if (eqIndex <= 0) {
                    continue;
                }

                var feature = trimmed.Substring(0, eqIndex).Trim();
                var value = trimmed.Substring(eqIndex + 1).Trim();
                _permissionsPolicyMissesValue |= value.Length == 0;
                if (value.StartsWith("(") && value.EndsWith(")")) {
                    value = value.Substring(1, value.Length - 2);
                }

                value = value.Replace("\"", string.Empty).Trim();
                PermissionsPolicy[feature] = value;
            }
        }

        private void ParseOriginAgentCluster(string headerValue) {
            OriginAgentClusterPresent = false;
            OriginAgentClusterEnabled = false;
            if (string.IsNullOrEmpty(headerValue)) {
                return;
            }

            OriginAgentClusterPresent = true;
            OriginAgentClusterEnabled = headerValue.Trim().Equals("?1", StringComparison.Ordinal);
        }

#if NET8_0_OR_GREATER
        private static string? ParseQuicVersion(string? headerValue) {
            if (string.IsNullOrEmpty(headerValue)) {
                return null;
            }

            var entries = headerValue.Split(',');
            foreach (var entry in entries) {
                var trimmed = entry.Trim();
                if (trimmed.StartsWith("h3", StringComparison.OrdinalIgnoreCase) ||
                    trimmed.StartsWith("quic", StringComparison.OrdinalIgnoreCase)) {
                    var eq = trimmed.IndexOf('=');
                    return eq > 0 ? trimmed.Substring(0, eq) : trimmed;
                }
            }

            return null;
        }
#endif
    }
}
