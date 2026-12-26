using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Net.Http;
using System.Threading;
using System.Threading.Tasks;

namespace DomainDetective {
    /// <summary>
    /// Analyzes HTTP Public Key Pinning (HPKP) headers.
    /// </summary>
    /// <para>Part of the DomainDetective project.</para>
    public class HPKPAnalysis : IHasAssessments {
        /// <summary>The analyzed URL or host.</summary>
        public string? Subject { get; set; }
        /// <summary>Gets a value indicating whether the Public-Key-Pins header was present.</summary>
        public bool HeaderPresent { get; private set; }
        /// <summary>Gets a value indicating whether all retrieved pins were syntactically valid.</summary>
        public bool PinsValid { get; private set; }
        /// <summary>Gets the max-age directive value.</summary>
        public int MaxAge { get; private set; }
        /// <summary>Gets a value indicating whether the includeSubDomains directive was present.</summary>
        public bool IncludesSubDomains { get; private set; }
        /// <summary>Gets the list of SHA-256 pin values.</summary>
        public List<string> Pins { get; private set; } = new();
        /// <summary>Gets the raw header value.</summary>
        public string? Header { get; private set; }

        /// <summary>
        /// Gets or sets a value indicating that the certificate is self-signed.
        /// When true a single pin is considered sufficient and will not cause
        /// <see cref="PinsValid"/> to be false.
        /// </summary>
        public bool SelfSignedCertificate { get; set; }

        /// <summary>Collected assessments during analysis.</summary>
        public List<Assessment> Assessments { get; } = new();

        /// <summary>Positive and negative recommendations derived from assessments.</summary>
        public IReadOnlyList<RecommendationAdvice> Recommendations => RecommendationEngine.From(Assessments);

        private record CacheEntry(string? Header, DateTimeOffset Expires);
        private static readonly ConcurrentDictionary<string, CacheEntry> _cache = new(StringComparer.OrdinalIgnoreCase);

        /// <summary>
        /// Maximum time a cached header is considered valid. Tests may override
        /// this to speed up expiration.
        /// </summary>
        public TimeSpan CacheDuration { get; set; } = TimeSpan.FromHours(1);

        /// <summary>
        /// Removes all cached results. Primarily used in unit tests to ensure
        /// isolation between runs.
        /// </summary>
        public static void ClearCache() => _cache.Clear();

        private static readonly HttpClient _client;

        static HPKPAnalysis()
        {
            _client = Helpers.HttpClientPlatformFactory.CreateRedirectClient();
        }

        private void ParseHeader(InternalLogger logger)
        {
            logger?.WriteWarningCode(HttpCodes.HpkpDeprecated, "HPKP header found but HPKP is obsolete (RFC 7469).");

            var parts = (Header ?? string.Empty).Split(';');
            var valid = true;
            foreach (var part in parts) {
                var trimmed = part.Trim();
                if (trimmed.StartsWith("pin-sha256=\"", StringComparison.OrdinalIgnoreCase) && trimmed.EndsWith("\"")) {
                    var b64 = trimmed.Substring(12, trimmed.Length - 13);
                    Pins.Add(b64);
                    try {
                        var bytes = Convert.FromBase64String(b64);
                        if (bytes.Length != 32) {
                            valid = false;
                        }
                    } catch (FormatException) {
                        valid = false;
                    }
                } else if (trimmed.StartsWith("max-age=", StringComparison.OrdinalIgnoreCase)) {
                    var value = trimmed.Substring(8);
                    if (int.TryParse(value, out var ma)) {
                        MaxAge = ma;
                    }
                } else if (string.Equals(trimmed, "includeSubDomains", StringComparison.OrdinalIgnoreCase)) {
                    IncludesSubDomains = true;
                }
            }
            PinsValid = valid && (SelfSignedCertificate ? Pins.Count >= 1 : Pins.Count >= 2);
            if (PinsValid) {
                logger?.WriteInformationCode(HpkpCodes.PinsValid, "HPKP pins are valid.");
            }
            if (IncludesSubDomains) {
                logger?.WriteInformationCode(HpkpCodes.IncludeSubDomains, "HPKP includeSubDomains directive present.");
            }
        }

        /// <summary>
        /// Performs an HTTP request to retrieve the Public-Key-Pins header and verifies
        /// that any advertised pins are valid base64-encoded SHA-256 hashes.
        /// </summary>
        /// <param name="url">The URL to request.</param>
        /// <param name="logger">Logger used for error reporting.</param>
        public Task AnalyzeUrl(string url, InternalLogger logger) => AnalyzeUrl(url, logger, CancellationToken.None);

        /// <summary>Requests the URL and evaluates its HPKP header.</summary>
        /// <param name="url">URL to request.</param>
        /// <param name="logger">Receives the findings.</param>
        /// <param name="cancellationToken">Cancels the request.</param>
        public async Task AnalyzeUrl(string url, InternalLogger logger, CancellationToken cancellationToken) {
            AssessmentCollector.StartRun(this, cancellationToken);
            using var _collector = AssessmentCollector.ForAnalysis(logger, this, category: "HPKP", target: url);
            Subject = url;
            HeaderPresent = false;
            PinsValid = false;
            Pins = new List<string>();
            Header = null;
            MaxAge = 0;
            IncludesSubDomains = false;

            try {
                if (_cache.TryGetValue(url, out var cached) && cached.Expires > DateTimeOffset.UtcNow) {
                    Header = cached.Header;
                    HeaderPresent = !string.IsNullOrEmpty(Header);
                    if (HeaderPresent) {
                        ParseHeader(logger);
                    }
                    return;
                }

                using var response = await _client.GetAsync(url, HttpCompletionOption.ResponseHeadersRead, cancellationToken);
                if (response.Headers.TryGetValues("Public-Key-Pins", out var values)) {
                    Header = string.Join(";", values);
                }
                HeaderPresent = !string.IsNullOrEmpty(Header);
                if (!HeaderPresent) {
                    _cache[url] = new CacheEntry(null, DateTimeOffset.UtcNow.Add(CacheDuration));
                    return;
                }

                ParseHeader(logger);

                _cache[url] = new CacheEntry(Header, DateTimeOffset.UtcNow.Add(CacheDuration));
            } catch (Exception ex) when (!cancellationToken.IsCancellationRequested) {
                logger?.WriteErrorCode(HpkpCodes.CheckFailed, "HPKP check failed for {0}: {1}", url, ex.Message);
            }
        }
    }
}
