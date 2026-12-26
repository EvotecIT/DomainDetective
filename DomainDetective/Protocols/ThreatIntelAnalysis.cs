using System;
using System.Collections.Generic;
using System.Linq;
using System.Net.Http;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using DomainDetective.Helpers;

namespace DomainDetective;

/// <summary>
/// Queries threat intelligence services for reputation data.
/// </summary>
/// <para>Part of the DomainDetective project.</para>
public class ThreatIntelAnalysis : IHasAssessments
{
    /// <summary>Gets or sets the subject value.</summary>
    public string? Subject { get; set; }
    /// <summary>Override Safe Browsing query.</summary>
    public Func<string, Task<string>>? GoogleSafeBrowsingOverride { private get; set; }
    /// <summary>Override PhishTank query.</summary>
    public Func<string, Task<string>>? PhishTankOverride { private get; set; }
    /// <summary>Override VirusTotal query returning JSON.</summary>
    public Func<string, Task<string>>? VirusTotalOverride { private get; set; }
    /// <summary>Override VirusTotal query returning a model.</summary>
    public Func<string, Task<VirusTotalObject?>>? VirusTotalObjectOverride { private get; set; }

    /// <summary>Results returned from the consulted sources.</summary>
    public List<ThreatIntelFinding> Listings { get; } = new();
    /// <summary>
    /// Risk from 0 to 100 according to VirusTotal: 15 points for each engine that calls the domain malicious and 5 for
    /// each that calls it suspicious, or how far the community votes are below zero when that is more.
    /// </summary>
    public int? RiskScore { get; private set; }
    /// <summary>VirusTotal community votes: below zero for malicious, above zero for harmless.</summary>
    public int? Reputation { get; private set; }
    /// <summary>If feed queries fail, explains why.</summary>
    public string? FailureReason { get; private set; }

    /// <summary>Composite risk score (0-100) normalized across providers.</summary>
    public int? CompositeScore { get; private set; }
    /// <summary>Severity derived from <see cref="CompositeScore"/>.</summary>
    public string? Severity { get; private set; }
    /// <summary>Confidence level (0.0-1.0) based on corroborating sources.</summary>
    public double? Confidence { get; private set; }

    private static readonly HttpClient _staticClient = new();
    private readonly HttpClient _client;
    private VirusTotalClient? _virusTotalClient;
    private DateTime? _urlHausLastSeenUtc = null;
    private DateTime? _openPhishLastSeenUtc = null;
    private DateTime? _vtLastAnalysisUtc = null;

    internal HttpClient Client => _client;

    /// <summary>
    /// Initializes a new instance of <see cref="ThreatIntelAnalysis"/>.
    /// </summary>
    /// <param name="client">Optional HTTP client used for requests.</param>
    public ThreatIntelAnalysis(HttpClient? client = null)
    {
        _client = client ?? _staticClient;
    }

    // Provider toggles and simple in-memory caching
    /// <summary>Gets or sets the enable url haus value.</summary>
    public bool EnableUrlHaus { get; set; } = true;
    /// <summary>Gets or sets the enable open phish value.</summary>
    public bool EnableOpenPhish { get; set; } = false; // requires feed access; override supported
    /// <summary>Gets or sets the cache ttl value.</summary>
    public TimeSpan CacheTtl { get; set; } = TimeSpan.FromMinutes(30);
    private readonly Dictionary<string, (DateTime ts, bool listed)> _cacheUrlHaus = new();
    private readonly Dictionary<string, (DateTime ts, bool listed)> _cacheOpenPhish = new();

    // Scoring weights (configurable)
    /// <summary>Gets or sets the weight google safe browsing value.</summary>
    public int WeightGoogleSafeBrowsing { get; set; } = 40;
    /// <summary>Gets or sets the weight phish tank value.</summary>
    public int WeightPhishTank { get; set; } = 25;
    /// <summary>Gets or sets the weight url haus value.</summary>
    public int WeightUrlHaus { get; set; } = 20;
    /// <summary>Gets or sets the weight open phish value.</summary>
    public int WeightOpenPhish { get; set; } = 25;
    /// <summary>Gets or sets the weight virus total listed value.</summary>
    public int WeightVirusTotalListed { get; set; } = 10;
    /// <summary>Gets or sets the weight virus total reputation value.</summary>
    public int WeightVirusTotalReputation { get; set; } = 30;

    // Recency decay configuration
    /// <summary>Gets or sets the fresh window value.</summary>
    public TimeSpan FreshWindow { get; set; } = TimeSpan.FromDays(7);
    /// <summary>Gets or sets the recent window value.</summary>
    public TimeSpan RecentWindow { get; set; } = TimeSpan.FromDays(30);
    /// <summary>Gets or sets the medium window value.</summary>
    public TimeSpan MediumWindow { get; set; } = TimeSpan.FromDays(90);
    /// <summary>Gets or sets the stale window value.</summary>
    public TimeSpan StaleWindow { get; set; } = TimeSpan.FromDays(180);
    /// <summary>Gets or sets the unknown recency factor value.</summary>
    public double UnknownRecencyFactor { get; set; } = 1.0;

    private static async Task<string> ReadAsStringAsync(HttpResponseMessage resp)
    {
        resp.EnsureSuccessStatusCode();
        return await resp.Content.ReadAsStringAsync();
    }

    private async Task<string> QueryGoogle(string domainName, string apiKey, CancellationToken ct)
    {
        if (GoogleSafeBrowsingOverride != null)
        {
            return await GoogleSafeBrowsingOverride(domainName);
        }

        var url = $"https://safebrowsing.googleapis.com/v4/threatMatches:find?key={apiKey}";
        var payload = new
        {
            client = new { clientId = "domain-detective", clientVersion = "1.0" },
            threatInfo = new
            {
                threatTypes = new[] { "MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE", "POTENTIALLY_HARMFUL_APPLICATION" },
                platformTypes = new[] { "ANY_PLATFORM" },
                threatEntryTypes = new[] { "URL" },
                threatEntries = new[] { new { url = domainName } }
            }
        };
        var json = JsonSerializer.Serialize(payload, JsonOptions.Default);
        using var content = new StringContent(json, Encoding.UTF8, "application/json");
        using var resp = await _client.PostAsync(url, content, ct);
        return await ReadAsStringAsync(resp);
    }

    private async Task<string> QueryPhishTank(string domainName, string apiKey, CancellationToken ct)
    {
        if (PhishTankOverride != null)
        {
            return await PhishTankOverride(domainName);
        }

        var url = $"https://checkurl.phishtank.com/checkurl/?format=json&app_key={apiKey}&url={Uri.EscapeDataString(domainName)}";
        using var resp = await _client.GetAsync(url, ct);
        return await ReadAsStringAsync(resp);
    }

    private async Task<VirusTotalObject?> QueryVirusTotal(string domainName, string apiKey, CancellationToken ct)
    {
        if (VirusTotalObjectOverride != null)
        {
            return await VirusTotalObjectOverride(domainName);
        }

        if (VirusTotalOverride != null)
        {
            var json = await VirusTotalOverride(domainName);
            return JsonSerializer.Deserialize<VirusTotalResponse>(json, VirusTotalJson.Options)?.Data;
        }

        _virusTotalClient ??= new VirusTotalClient(apiKey);
        if (string.IsNullOrEmpty(_virusTotalClient.ApiKey))
        {
            _virusTotalClient.ApiKey = apiKey;
        }

        var isIp = System.Net.IPAddress.TryParse(domainName, out _);
        var result = isIp
            ? await _virusTotalClient.GetIpAddress(domainName, ct).ConfigureAwait(false)
            : await _virusTotalClient.GetDomain(domainName, ct).ConfigureAwait(false);
        _vtLastAnalysisUtc = null;
        var data = result?.Data;
        try { if (data?.Attributes?.LastAnalysisDateEpoch is long ts) _vtLastAnalysisUtc = DateTimeOffset.FromUnixTimeSeconds(ts).UtcDateTime; } catch { }
        return data;
    }

    private static bool ParseGoogle(string json)
    {
        using var doc = JsonDocument.Parse(json);
        return doc.RootElement.TryGetProperty("matches", out var m) && m.GetArrayLength() > 0;
    }

    private static bool ParsePhishTank(string json)
    {
        using var doc = JsonDocument.Parse(json);
        if (!doc.RootElement.TryGetProperty("results", out var res))
        {
            // An error or meta-only body answers nothing; treat it as a failed query, not a clean one.
            throw new System.IO.InvalidDataException("PhishTank response has no results.");
        }
        // Without an explicit in_database answer (and a valid flag for an entry it holds) nothing was answered.
        bool inDb = PhishTankFlag(res, "in_database") ?? throw new System.IO.InvalidDataException("PhishTank response has no in_database answer.");
        if (!inDb) return false;
        return PhishTankFlag(res, "valid") ?? throw new System.IO.InvalidDataException("PhishTank response has no valid answer.");
    }

    // PhishTank writes its flags as JSON booleans or as "true"/"false" strings.
    private static bool? PhishTankFlag(JsonElement results, string name)
    {
        if (results.ValueKind != JsonValueKind.Object || !results.TryGetProperty(name, out JsonElement value)) return null;
        return value.ValueKind switch
        {
            JsonValueKind.True => true,
            JsonValueKind.False => false,
            JsonValueKind.String when string.Equals(value.GetString(), "true", StringComparison.OrdinalIgnoreCase) => true,
            JsonValueKind.String when string.Equals(value.GetString(), "false", StringComparison.OrdinalIgnoreCase) => false,
            _ => null
        };
    }

    /// <summary>Override URLhaus host lookup (for tests). Returns provider JSON.</summary>
    public Func<string, Task<string>>? UrlHausOverride { private get; set; }

    /// <summary>Key for the URLhaus service of abuse.ch, which answers only with one. It is free at https://auth.abuse.ch/.</summary>
    public string? UrlHausAuthKey { get; set; }

    // URLhaus host lookup. Null when there is no key: the service was not asked. A failed request or an unexpected answer throws, so it is recorded as a
    // failed query rather than a clean one.
    private async Task<bool?> QueryUrlHausListed(string domainName, CancellationToken ct)
    {
        {
            if (_cacheUrlHaus.TryGetValue(domainName, out var e) && DateTime.UtcNow - e.ts < CacheTtl) {
                return e.listed;
            }
            string json;
            if (UrlHausOverride != null) {
                json = await UrlHausOverride(domainName);
            } else if (string.IsNullOrWhiteSpace(UrlHausAuthKey)) {
                return null;
            } else {
                using var content = new System.Net.Http.FormUrlEncodedContent(new[] { new KeyValuePair<string,string>("host", domainName) });
                using var request = new HttpRequestMessage(HttpMethod.Post, "https://urlhaus-api.abuse.ch/v1/host/") { Content = content };
                request.Headers.TryAddWithoutValidation("Auth-Key", UrlHausAuthKey);
                using var resp = await _client.SendAsync(request, ct);
                resp.EnsureSuccessStatusCode();
                json = await ReadAsStringAsync(resp);
            }
            using var doc = JsonDocument.Parse(json);
            bool listed = false;
            _urlHausLastSeenUtc = null;
            string? queryStatus = doc.RootElement.TryGetProperty("query_status", out var statusElement) ? statusElement.GetString() : null;
            if (queryStatus != "ok" && queryStatus != "no_results") {
                throw new InvalidOperationException("URLhaus returned query_status '" + (queryStatus ?? "missing") + "'.");
            }
            if (queryStatus == "ok") {
                if (doc.RootElement.TryGetProperty("url_count", out var count) && count.GetInt32() > 0) listed = true;
                // Try to extract most recent timestamp from urls[] entries
                if (doc.RootElement.TryGetProperty("urls", out var urls) && urls.ValueKind == JsonValueKind.Array) {
                    DateTime? last = null;
                    foreach (var u in urls.EnumerateArray()) {
                        string? s = null;
                        if (u.TryGetProperty("last_online", out var lo) && lo.ValueKind == JsonValueKind.String) s = lo.GetString();
                        else if (u.TryGetProperty("date_added", out var da) && da.ValueKind == JsonValueKind.String) s = da.GetString();
                        if (!string.IsNullOrWhiteSpace(s) && DateTime.TryParse(s, out var dt)) {
                            if (!last.HasValue || dt.ToUniversalTime() > last.Value) last = dt.ToUniversalTime();
                        }
                    }
                    _urlHausLastSeenUtc = last;
                }
            }
            _cacheUrlHaus[domainName] = (DateTime.UtcNow, listed);
            return listed;
        }
    }

    /// <summary>Override for OpenPhish JSON/CSV checks (for tests). Returns provider JSON.</summary>
    public Func<string, Task<string>>? OpenPhishOverride { private get; set; }
    // Accepts JSON { "listed": true|false } or the plain words "listed" / "not listed". Anything else is not an answer,
    // so it throws and is recorded as a failed query rather than a clean one.
    private static bool ParseOpenPhish(string? text) {
        string trimmed = (text ?? string.Empty).Trim();
        if (trimmed.StartsWith("{", StringComparison.Ordinal)) {
            using var doc = JsonDocument.Parse(trimmed);
            if (doc.RootElement.TryGetProperty("listed", out var l) && (l.ValueKind == JsonValueKind.True || l.ValueKind == JsonValueKind.False)) {
                return l.GetBoolean();
            }
            throw new InvalidOperationException("OpenPhish answer has no 'listed' value.");
        }
        if (string.Equals(trimmed, "listed", StringComparison.OrdinalIgnoreCase)) return true;
        if (string.Equals(trimmed, "not listed", StringComparison.OrdinalIgnoreCase)) return false;
        throw new InvalidOperationException("OpenPhish answer was not recognized.");
    }

    // Null when no OpenPhish source is configured: the feed was not queried. A failing source throws.
    private async Task<bool?> QueryOpenPhishListed(string domainName, CancellationToken ct)
    {
        {
            if (_cacheOpenPhish.TryGetValue(domainName, out var e) && DateTime.UtcNow - e.ts < CacheTtl) {
                return e.listed;
            }
            if (OpenPhishOverride != null) {
                var text = await OpenPhishOverride(domainName);
                bool listed = ParseOpenPhish(text);
                _cacheOpenPhish[domainName] = (DateTime.UtcNow, listed);
                return listed;
            }
        }
        return null; // no feed source configured; downloading the full feed is left to the caller
    }


    /// <summary>
    /// Queries all enabled reputation services.
    /// </summary>
    public async Task Analyze(string domainName, string? googleApiKey, string? phishTankApiKey, string? virusTotalApiKey, InternalLogger logger, CancellationToken ct = default)
    {
        AssessmentCollector.StartRun(this, ct);
        using var _collector = AssessmentCollector.ForAnalysis(logger, this, category: "THREATINTEL", target: domainName);
        Listings.Clear();
        RiskScore = null;
        Reputation = null;
        FailureReason = null;
        Subject = domainName;

        var googleListed = false;
        var phishListed = false;
        var vtListed = false;
        var urlHausListed = false;
        var openPhishListed = false;
        var googleState = ThreatIntelQueryState.NotQueried;
        var phishState = ThreatIntelQueryState.NotQueried;
        var vtState = ThreatIntelQueryState.NotQueried;
        var urlHausState = ThreatIntelQueryState.NotQueried;
        var openPhishState = ThreatIntelQueryState.NotQueried;

        if (googleApiKey != null && !string.IsNullOrWhiteSpace(googleApiKey))
        {
            try
            {
                var json = await QueryGoogle(domainName, googleApiKey, ct);
                googleListed = ParseGoogle(json);
                googleState = StateFor(googleListed);
            }
            catch (Exception ex) when (ex is not OperationCanceledException || !ct.IsCancellationRequested)
            {
                googleState = ThreatIntelQueryState.Failed;
                logger?.WriteErrorCode(ThreatIntelCodes.GsbQueryFailed, "Google Safe Browsing query failed: {0}", ex.Message);
                FailureReason = $"Google Safe Browsing query failed: {ex.Message}";
            }
        }

        if (phishTankApiKey != null && !string.IsNullOrWhiteSpace(phishTankApiKey))
        {
            try
            {
                var json = await QueryPhishTank(domainName, phishTankApiKey, ct);
                phishListed = ParsePhishTank(json);
                phishState = StateFor(phishListed);
            }
            catch (Exception ex) when (ex is not OperationCanceledException || !ct.IsCancellationRequested)
            {
                phishState = ThreatIntelQueryState.Failed;
                logger?.WriteErrorCode(ThreatIntelCodes.PhishTankQueryFailed, "PhishTank query failed: {0}", ex.Message);
                FailureReason = $"PhishTank query failed: {ex.Message}";
            }
        }

        if (virusTotalApiKey != null && !string.IsNullOrWhiteSpace(virusTotalApiKey))
        {
            try
            {
                var result = await QueryVirusTotal(domainName, virusTotalApiKey, ct).ConfigureAwait(false);
                vtListed = result?.Attributes?.LastAnalysisStats?.Malicious > 0;
                Reputation = result?.Attributes?.Reputation;
                RiskScore = VirusTotalRisk(result?.Attributes);
                // A response without analysis statistics answers nothing, so it is a failed query, not a clean one.
                vtState = result?.Attributes?.LastAnalysisStats == null ? ThreatIntelQueryState.Failed : StateFor(vtListed);
                if (RiskScore.HasValue && RiskScore.Value >= 70)
                {
                    logger?.WriteWarningCode(ThreatIntelCodes.VirusTotalRiskHigh, "VirusTotal risk score {0} for {1} is high: {2} engines call it malicious.", RiskScore.Value, domainName, result?.Attributes?.LastAnalysisStats?.Malicious ?? 0);
                }
            }
            catch (Exception ex) when (ex is not OperationCanceledException || !ct.IsCancellationRequested)
            {
                vtState = ThreatIntelQueryState.Failed;
                logger?.WriteErrorCode(ThreatIntelCodes.VirusTotalQueryFailed, "VirusTotal query failed: {0}", ex.Message);
                FailureReason = $"VirusTotal query failed: {ex.Message}";
            }
        }

        // URLhaus (asked when there is a key, unless disabled)
        if (EnableUrlHaus)
        {
            try {
                bool? urlHaus = await QueryUrlHausListed(domainName, ct);
                urlHausListed = urlHaus == true;
                urlHausState = urlHaus.HasValue ? StateFor(urlHausListed) : ThreatIntelQueryState.NotQueried;
            } catch (Exception ex) when (ex is not OperationCanceledException || !ct.IsCancellationRequested) {
                urlHausState = ThreatIntelQueryState.Failed;
                logger?.WriteErrorCode(ThreatIntelCodes.UrlHausQueryFailed, "URLHaus query failed: {0}", ex.Message);
                FailureReason = $"URLHaus query failed: {ex.Message}";
            }
        }

        // OpenPhish (disabled by default, requires override or separate feed arrangement)
        if (EnableOpenPhish)
        {
            try {
                bool? openPhish = await QueryOpenPhishListed(domainName, ct);
                openPhishListed = openPhish == true;
                openPhishState = openPhish.HasValue ? StateFor(openPhishListed) : ThreatIntelQueryState.NotQueried;
            } catch (Exception ex) when (ex is not OperationCanceledException || !ct.IsCancellationRequested) {
                openPhishState = ThreatIntelQueryState.Failed;
                logger?.WriteErrorCode(ThreatIntelCodes.OpenPhishQueryFailed, "OpenPhish query failed: {0}", ex.Message);
                FailureReason = $"OpenPhish query failed: {ex.Message}";
            }
        }

        Listings.Add(new ThreatIntelFinding { Source = ThreatIntelSource.GoogleSafeBrowsing, IsListed = googleListed, State = googleState });
        Listings.Add(new ThreatIntelFinding { Source = ThreatIntelSource.PhishTank, IsListed = phishListed, State = phishState });
        Listings.Add(new ThreatIntelFinding { Source = ThreatIntelSource.VirusTotal, IsListed = vtListed, State = vtState });
        Listings.Add(new ThreatIntelFinding { Source = ThreatIntelSource.UrlHaus, IsListed = urlHausListed, State = urlHausState });
        if (EnableOpenPhish)
            Listings.Add(new ThreatIntelFinding { Source = ThreatIntelSource.OpenPhish, IsListed = openPhishListed, State = openPhishState });

        // Compute composite score and confidence
        ComputeComposite(domainName, googleListed, phishListed, vtListed, urlHausListed, openPhishListed, RiskScore);
        foreach (var listing in Listings.Where(static l => l.IsListed && l.Source != ThreatIntelSource.VirusTotal)) {
            logger?.WriteErrorCode(ThreatIntelCodes.Listed, "{0} lists {1} as harmful.", listing.Source, domainName);
        }
        // Services that were not asked, or did not answer, say nothing about the domain.
        if (Listings.Any(static l => l.State == ThreatIntelQueryState.Clean) && !Listings.Any(static l => l.IsListed) && (RiskScore ?? 0) == 0) {
            logger?.WriteInformationCode(ThreatIntelCodes.NoListings, "No threat intelligence listings for {0}", domainName);
        }
    }

    private static int? VirusTotalRisk(VirusTotalAttributes? attributes) {
        // Without engine results only a bad reputation says anything; the rest is unknown, not harmless.
        if (attributes == null || attributes.LastAnalysisStats == null && !(attributes.Reputation < 0)) return null;
        long engines = 15L * (attributes.LastAnalysisStats?.Malicious ?? 0) + 5L * (attributes.LastAnalysisStats?.Suspicious ?? 0);
        return (int)Math.Min(100, Math.Max(engines, -(long)(attributes.Reputation ?? 0)));
    }

    private static ThreatIntelQueryState StateFor(bool listed) => listed ? ThreatIntelQueryState.Listed : ThreatIntelQueryState.Clean;

    /// <summary>Gets the assessments value.</summary>
    public List<Assessment> Assessments { get; } = new();
    /// <summary>Represents the recommendations value.</summary>
    public IReadOnlyList<RecommendationAdvice> Recommendations => RecommendationEngine.From(Assessments);

    private void ComputeComposite(string domain, bool gsb, bool phish, bool vt, bool urlHaus, bool openPhish, int? risk)
    {
        // Base weights per source with recency decay
        int score = 0;
        double fGsb = Factor(null); // GSB recency not exposed; treat as unknown
        double fPhish = Factor(null);
        double fUrlHaus = Factor(_urlHausLastSeenUtc);
        double fOpenPhish = Factor(_openPhishLastSeenUtc);
        double fVt = Factor(_vtLastAnalysisUtc);

        if (gsb) score += (int)System.Math.Round(WeightGoogleSafeBrowsing * fGsb);
        if (phish) score += (int)System.Math.Round(WeightPhishTank * fPhish);
        if (urlHaus) score += (int)System.Math.Round(WeightUrlHaus * fUrlHaus);
        if (openPhish) score += (int)System.Math.Round(WeightOpenPhish * fOpenPhish);
        // VirusTotal component: listing + reputation mapping (decayed)
        if (vt) score += (int)System.Math.Round(WeightVirusTotalListed * fVt); // small boost for any malicious engines
        if (risk.HasValue)
        {
            var vtComponent = (int)System.Math.Round(System.Math.Min(WeightVirusTotalReputation, System.Math.Max(0, risk.Value)) * fVt);
            score += vtComponent;
        }
        score = Math.Min(100, score);
        CompositeScore = score;

        // Severity mapping
        Severity = score >= 80 ? "Critical"
                 : score >= 60 ? "High"
                 : score >= 40 ? "Medium"
                 : score >= 20 ? "Low"
                 : "None";

        // Confidence: proportion of corroboration across sources with heuristic weights
        double conf = 0.0;
        if (gsb) conf += 0.4 * fGsb;       // high confidence
        if (phish) conf += 0.25 * fPhish;
        if (urlHaus) conf += 0.2 * fUrlHaus;
        if (openPhish) conf += 0.25 * fOpenPhish;
        if (vt && (risk ?? 0) >= 50) conf += 0.2 * fVt; // only add VT when strong
        Confidence = Math.Min(1.0, Math.Round(conf, 2));
    }

    private double Factor(DateTime? lastSeenUtc)
    {
        if (!lastSeenUtc.HasValue) return UnknownRecencyFactor;
        var age = DateTime.UtcNow - lastSeenUtc.Value;
        if (age <= FreshWindow) return 1.0;
        if (age <= RecentWindow) return 0.75;
        if (age <= MediumWindow) return 0.5;
        if (age <= StaleWindow) return 0.25;
        return 0.1;
    }
}
