using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Linq;
using System.Net.Http;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;
using DnsClientX;
using System.Text.Json;
using System.IO;

namespace DomainDetective;

/// <summary>
/// Performs a static (non-browser) scan of a web page to collect resource metadata and host TLS summaries.
/// </summary>
/// <para>Focuses on data gathering and reuse of existing HttpAnalysis and TLS helpers.</para>
public partial class WebStaticScanAnalysis : IHasAssessments
{
    private int _requestIdSeed = 0;
    private readonly System.Collections.Concurrent.ConcurrentDictionary<string, int> _requestIdByUrl = new(System.StringComparer.OrdinalIgnoreCase);
    private int _hostGroupSeed = 0;
    /// <summary>Gets or sets the subject value.</summary>
    public string? Subject { get; set; }
    /// <summary>Gets or sets the timeout value.</summary>
    public TimeSpan Timeout { get; set; } = TimeSpan.FromSeconds(30);
    /// <summary>Whole static-scan cancellation budget, including HTTP discovery and TLS/DNS/RDAP enrichment.</summary>
    public TimeSpan AnalysisTimeout { get; set; } = TimeSpan.FromSeconds(60);
    /// <summary>Budget for each host TLS probe, including connection and handshake.</summary>
    public TimeSpan TlsProbeTimeout { get; set; } = TimeSpan.FromSeconds(5);
    /// <summary>Budget for a shared IP RDAP lookup.</summary>
    public TimeSpan RdapQueryTimeout { get; set; } = TimeSpan.FromSeconds(10);
    /// <summary>Whether the configured scan finished within its analysis budget.</summary>
    public bool AnalysisComplete { get; private set; }
    /// <summary>Gets or sets the max resources value.</summary>
    public int MaxResources { get; set; } = 300;
    /// <summary>Gets or sets the concurrency value.</summary>
    public int Concurrency { get; set; } = 8;
    /// <summary>Maximum parallel header fetches for discovered resources; 0 defers to Concurrency.</summary>
    public int DiscoveryConcurrency { get; set; } = 0;
    /// <summary>Maximum parallel CSS fetches/processing; 0 defers to Concurrency.</summary>
    public int CssConcurrency { get; set; } = 0;
    /// <summary>Maximum parallel TLS probes; 0 defers to Concurrency.</summary>
    public int TlsConcurrency { get; set; } = 0;
    /// <summary>Maximum parallel DNS/RDAP enrichments; 0 defers to Concurrency.</summary>
    public int DnsConcurrency { get; set; } = 0;
    /// <summary>Gets or sets the respect robots value.</summary>
    public bool RespectRobots { get; set; } = false;
    /// <summary>Gets or sets the enable threat intel value.</summary>
    public bool EnableThreatIntel { get; set; } = false;
    /// <summary>When true, skip third-party resources; only first-party (same registrable domain) are fetched.</summary>
    public bool SkipThirdParty { get; set; } = false;
    /// <summary>Maximum number of resources to fetch per host. Applies to initial and CSS-discovered resources.</summary>
    public int MaxResourcesPerHost { get; set; } = 50;

    /// <summary>DNS configuration used for host/IP enrichment when needed.</summary>
    public DnsConfiguration DnsConfiguration { get; set; } = new DnsConfiguration();

    /// <summary>Optional function to obtain the registrable domain (PSL).</summary>
    public Func<string, string>? GetRegistrableDomain { get; set; }
    /// <summary>Optional path to a JSON rules file defining additional tech detection patterns.</summary>
    public string? TechRulesPath { get; set; }
    private TechRuleSet? _techRules;
    private bool _techRulesTried;
    private readonly object _sync = new();
    // Link checking controls
    /// <summary>Gets or sets the follow links value.</summary>
    public bool FollowLinks { get; set; } = false;
    /// <summary>Gets or sets the link max depth value.</summary>
    public int LinkMaxDepth { get; set; } = 0;
    /// <summary>Gets or sets the link max pages value.</summary>
    public int LinkMaxPages { get; set; } = 100;
    /// <summary>Gets or sets the link first party only value.</summary>
    public bool LinkFirstPartyOnly { get; set; } = true;
    /// <summary>Gets or sets the link concurrency value.</summary>
    public int LinkConcurrency { get; set; } = 0;
    /// <summary>When true, skips static resource discovery and performs link checks only.</summary>
    public bool LinkOnly { get; set; } = false;

    

    /// <summary>Gets or sets the main http analysis value.</summary>
    public HttpAnalysis? MainHttpAnalysis { get; private set; }
    /// <summary>Final URI of the main document after redirects.</summary>
    public Uri? MainFinalUri { get; private set; }
    /// <summary>Registrable domain derived from the scanned URL host.</summary>
    public string? PrimaryRegistrableDomain { get; private set; }
    /// <summary>Extracted HTML page title when available.</summary>
    public string? PageTitle { get; private set; }
    /// <summary>Gets the requests value.</summary>
    public List<StaticRequest> Requests { get; } = new();
    /// <summary>Gets the hosts value.</summary>
    public Dictionary<string, StaticHost> Hosts { get; } = new(StringComparer.OrdinalIgnoreCase);
    /// <summary>Gets the bytes by type value.</summary>
    public Dictionary<string, long> BytesByType { get; } = new(StringComparer.OrdinalIgnoreCase);
    /// <summary>Technologies detected via compiled rules and optional JSON extensions.</summary>
    public HashSet<string> TechDetections { get; } = new(StringComparer.OrdinalIgnoreCase);
    /// <summary>Tracker domains used during the scan (suffix-based, curated list).</summary>
    public HashSet<string> TrackersUsed { get; } = new(StringComparer.OrdinalIgnoreCase);
    /// <summary>Total number of Set-Cookie headers observed across resource requests.</summary>
    public int CookiesSet { get => _cookiesSet; private set => _cookiesSet = value; }
    private int _cookiesSet;
    /// <summary>Adjacency list of request graph: parent RequestId -> list of child RequestIds.</summary>
    public System.Collections.Generic.Dictionary<int, System.Collections.Generic.List<int>> RequestAdjacency { get; } = new System.Collections.Generic.Dictionary<int, System.Collections.Generic.List<int>>();
    /// <summary>Gets the assessments value.</summary>
    public List<Assessment> Assessments { get; } = new();
    /// <summary>Represents the recommendations value.</summary>
    public IReadOnlyList<RecommendationAdvice> Recommendations => RecommendationEngine.From(Assessments);
    /// <summary>Detailed records for each technology detection.</summary>
    public System.Collections.Generic.List<TechDetectionDetail> TechDetails { get; } = new();
    /// <summary>Aggregated cookie attribute posture for first-party cookies observed.</summary>
    public CookieAttributeSummary CookieSummary { get; } = new CookieAttributeSummary();
    /// <summary>Aggregated CORS headers posture for first-party responses.</summary>
    public CorsSummary Cors { get; } = new CorsSummary();
    /// <summary>Aggregated Server-Timing metrics observed on first-party responses.</summary>
    public ServerTimingSummary ServerTiming { get; } = new ServerTimingSummary();
    /// <summary>Link hints discovered in the main document (preconnect/dns-prefetch/preload/prefetch).</summary>
    public System.Collections.Generic.List<LinkHint> LinkHints { get; } = new System.Collections.Generic.List<LinkHint>();
    /// <summary>Sitemaps referenced by robots.txt for the primary host (no crawling).</summary>
    public System.Collections.Generic.List<string> RobotsSitemaps { get; } = new System.Collections.Generic.List<string>();
    /// <summary>Counts of structured data schema types found in application/ld+json blocks.</summary>
    public System.Collections.Generic.Dictionary<string,int> StructuredDataTypes { get; } = new System.Collections.Generic.Dictionary<string,int>(System.StringComparer.OrdinalIgnoreCase);
    /// <summary>Structured tracker detections with evidence instead of plain strings.</summary>
    public System.Collections.Generic.List<TrackerDetection> TrackerDetails { get; } = new System.Collections.Generic.List<TrackerDetection>();
    /// <summary>List of broken resources (HTTP status >= 400 or failed) discovered during the scan.</summary>
    public System.Collections.Generic.List<BrokenResource> BrokenResources { get; } = new System.Collections.Generic.List<BrokenResource>();

    

    // Regex helpers moved to Regexes partial

    /// <summary>Executes the analyze operation.</summary>
    public async Task Analyze(string url, InternalLogger logger, CancellationToken cancellationToken = default)
    {
        if (AnalysisTimeout <= TimeSpan.Zero) { throw new ArgumentOutOfRangeException(nameof(AnalysisTimeout)); }
        if (TlsProbeTimeout <= TimeSpan.Zero) { throw new ArgumentOutOfRangeException(nameof(TlsProbeTimeout)); }
        if (RdapQueryTimeout <= TimeSpan.Zero) { throw new ArgumentOutOfRangeException(nameof(RdapQueryTimeout)); }
        cancellationToken.ThrowIfCancellationRequested();
        AnalysisComplete = false;
        AssessmentCollector.StartRun(this, cancellationToken);
        using var collector = AssessmentCollector.ForAnalysis(logger, this, category: "WEBSTATIC", target: url);
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        deadline.CancelAfter(AnalysisTimeout);
        try {
            await AnalyzeCore(url, logger, deadline.Token).ConfigureAwait(false);
            deadline.Token.ThrowIfCancellationRequested();
            cancellationToken.ThrowIfCancellationRequested();
            AnalysisComplete = true;
        } catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested && deadline.IsCancellationRequested) {
            logger?.WriteInformationCode("WEBSTATIC.Analysis.Incomplete", "Static web analysis budget exhausted; remaining resources and enrichment were not checked.");
        }
    }

    private async Task AnalyzeCore(string url, InternalLogger logger, CancellationToken cancellationToken) {
        Subject = url;
        Requests.Clear();
        Hosts.Clear();
        _cookiesSet = 0;
        CookieSummary.Clear();
        Cors.Clear();
        ServerTiming.Clear();
        LinkHints.Clear();
        RobotsSitemaps.Clear();

        using var http = new HttpClient(new HttpClientHandler { AllowAutoRedirect = true }) { Timeout = Timeout };
        Uri baseUri = new Uri(url);
        PrimaryRegistrableDomain = GetRegistrableDomain?.Invoke(baseUri.Host) ?? baseUri.Host;

        // Progress: start
        logger.WriteVerbose("[WEB] Static scan start: {0}", url);
        logger.WriteProgress("WEBSTATIC", "Fetch main document", 5.0, 0, 6);
        // 1) Reuse HttpAnalysis for main document posture
        MainHttpAnalysis = new HttpAnalysis();
        await MainHttpAnalysis.AnalyzeUrl(url, checkHsts: true, logger: logger, collectHeaders: true, captureBody: true, cancellationToken);
        string? body = MainHttpAnalysis.Body;
        try { logger.WriteVerbose("[WEB] Main document: {0} ({1} bytes)", MainHttpAnalysis.StatusCode, MainHttpAnalysis.BodyLength ?? (body?.Length ?? 0)); } catch { }
        // Add main document as the first request entry for waterfall/ordering
        try
        {
            var mainVisited = MainHttpAnalysis?.VisitedUrls;
            var finalUrl = (mainVisited != null && mainVisited.Count > 0) ? mainVisited[mainVisited.Count - 1] : url;
            var finalUri = new Uri(finalUrl);
            MainFinalUri = finalUri;
            var host = finalUri.Host;
            var reqMain = new StaticRequest
            {
                Url = url,
                FinalUrl = finalUrl,
                Host = host,
                Method = "GET",
                StatusCode = MainHttpAnalysis?.StatusCode ?? 0,
                StatusClass = ToStatusClass(MainHttpAnalysis?.StatusCode ?? 0),
                ProtocolVersion = MainHttpAnalysis?.ProtocolVersion?.ToString(),
                Http2 = MainHttpAnalysis?.Http2Supported == true,
                Http3 = MainHttpAnalysis?.Http3Supported == true,
                ContentType = null,
                ContentSupertype = MediaSupertype.Unknown,
                ContentLength = MainHttpAnalysis?.DeclaredContentLength ?? (MainHttpAnalysis?.BodyTruncated != true ? MainHttpAnalysis?.BodyLength : null),
                CapturedBodyLength = MainHttpAnalysis?.BodyLength,
                BodyTruncated = MainHttpAnalysis?.BodyTruncated == true,
                CategoryKind = ResourceCategory.Document,
                Source = "MAIN",
                SourceKind = ResourceSourceKind.Html,
                Referrer = null,
                Depth = 0,
                FirstParty = true,
                StartedAtUtc = System.DateTimeOffset.UtcNow - (MainHttpAnalysis?.ResponseTime ?? System.TimeSpan.Zero),
                CompletedAtUtc = System.DateTimeOffset.UtcNow,
                HeaderDurationMs = (int?)(MainHttpAnalysis?.ResponseTime.TotalMilliseconds),
                WasRedirected = !string.Equals(finalUrl, url, StringComparison.OrdinalIgnoreCase),
                HstsPresent = MainHttpAnalysis?.HstsPresent == true
            };
            // Redirect classification for main document
            try
            {
                var fromU = new Uri(url); var toU = new Uri(finalUrl);
                if (!string.Equals(toU.AbsoluteUri, fromU.AbsoluteUri, StringComparison.OrdinalIgnoreCase))
                {
                    reqMain.RedirectKind = ClassifyRedirect(fromU, toU);
                    reqMain.RedirectHopCount = Math.Max(1, (MainHttpAnalysis?.VisitedUrls?.Count ?? 1) - 1);
                    reqMain.RedirectToHost = toU.Host;
                    reqMain.RedirectToScheme = toU.Scheme;
                    RecordRedirect(fromU.Host, reqMain);
                }
            }
            catch { }

            lock (_sync)
            {
                reqMain.Id = System.Threading.Interlocked.Increment(ref _requestIdSeed);
                Requests.Insert(0, reqMain);
                _requestIdByUrl.TryAdd(reqMain.Url, reqMain.Id);
                if (!string.IsNullOrWhiteSpace(reqMain.FinalUrl)) _requestIdByUrl.TryAdd(reqMain.FinalUrl, reqMain.Id);
                if (!Hosts.TryGetValue(host, out var h))
                {
                    h = new StaticHost { Host = host, RegistrableDomain = GetRegistrableDomain?.Invoke(host) };
                    Hosts[host] = h;
                }
                if (h.GroupId == 0) h.GroupId = System.Threading.Interlocked.Increment(ref _hostGroupSeed);
                h.RequestCount++;
                // classify first/third party later globally; set FirstParty true for main
                h.FirstParty = true;
                reqMain.HostGroupId = h.GroupId;
                if (reqMain.ContentLength.HasValue)
                {
                    h.Bytes += reqMain.ContentLength.Value;
                    var catKey = CategoryKey(reqMain.CategoryKind);
                    h.BytesByType[catKey] = h.BytesByType.TryGetValue(catKey, out var bv) ? bv + reqMain.ContentLength.Value : reqMain.ContentLength.Value;
                    BytesByType[catKey] = BytesByType.TryGetValue(catKey, out var v) ? v + reqMain.ContentLength.Value : reqMain.ContentLength.Value;
                }
            }
        }
        catch { }
        // Title extraction
        try {
            if (!string.IsNullOrWhiteSpace(body))
            {
                var m = System.Text.RegularExpressions.Regex.Match(body, "<title>(.*?)</title>", System.Text.RegularExpressions.RegexOptions.IgnoreCase | System.Text.RegularExpressions.RegexOptions.Singleline);
                if (m.Success) PageTitle = System.Net.WebUtility.HtmlDecode((m.Groups[1].Value ?? string.Empty).Trim());
            }
        } catch { }
        // Inspect base headers for technology hints (X-Powered-By, Set-Cookie, X-Generator)
        try {
            using var headReq = new HttpRequestMessage(HttpMethod.Head, baseUri);
            using var headResp = await http.SendAsync(headReq, HttpCompletionOption.ResponseHeadersRead, cancellationToken);
            // X-Powered-By
            if (headResp.Headers.TryGetValues("X-Powered-By", out var xp))
            {
                foreach (var v in xp)
                {
                    var low = (v ?? string.Empty).ToLowerInvariant();
                    if (low.Contains("php")) TechDetections.Add("PHP");
                    if (low.Contains("asp.net core")) TechDetections.Add("ASP.NET Core");
                    else if (low.Contains("asp.net")) TechDetections.Add("ASP.NET");
                    if (low.Contains("express")) TechDetections.Add("Express");
                    if (low.Contains("laravel")) TechDetections.Add("Laravel");
                    if (low.Contains("django")) TechDetections.Add("Django");
                }
            }
            // X-Generator
            if (headResp.Headers.TryGetValues("X-Generator", out var xg))
            {
                foreach (var v in xg) if (!string.IsNullOrWhiteSpace(v)) TechDetections.Add(v.Split(' ')[0]);
            }
            // Server header will be processed by signature catalog (Header rules)
            // Cookies → framework hints + posture aggregation for first-party
            if (headResp.Headers.TryGetValues("Set-Cookie", out var cookies))
            {
                foreach (var c in cookies)
                {
                    var low = (c ?? string.Empty).ToLowerInvariant();
                    if (low.Contains("phpsessid")) TechDetections.Add("PHP");
                    if (low.Contains("laravel_session")) TechDetections.Add("Laravel");
                    if (low.Contains("aspxauth") || low.Contains("asp.net_sessionid")) TechDetections.Add("ASP.NET");
                    if (low.Contains("_shopify") || low.Contains("shopify")) TechDetections.Add("Shopify");
                    if (low.Contains("wordpress_") || low.Contains("wp-settings") || low.Contains("woocommerce")) TechDetections.Add("WordPress");
                    if (low.Contains("xsrf-token")) TechDetections.Add("Angular");
                }
                try { RecordCookies(baseUri.Host, headResp); } catch { }
            }
            // Apply header/cookie/meta rules (typed + optional JSON)
            TechSignatureCatalog.ApplyHeadersCookiesMeta(headResp, body, TechDetections, TechDetails);
            // Optional JSON extension rules
            ApplyHeaderCookieMetaRules(headResp, body);
            // CORS and Server-Timing posture (first-party only)
            try { RecordCorsHeaders(baseUri.Host, headResp); } catch { }
            try { RecordServerTiming(baseUri.Host, headResp); } catch { }
            try { RecordCacheHeaders(baseUri.Host, headResp); } catch { }
            try { RecordHeaderFrequency(baseUri.Host, headResp); } catch { }
        } catch { }

        if (MainHttpAnalysis != null) DetectTechFromHeadersAndBody(MainHttpAnalysis, body);
        logger.WriteProgress("WEBSTATIC", "Discover resources", 20.0, 1, 6);

        // Discover link hints and structured data in main HTML (no network activity)
        try { ParseLinkHintsFromBody(baseUri, body); } catch { }
        try { ParseStructuredDataFromBody(body); } catch { }

        if (LinkOnly)
        {
            // Link-only mode: skip static resource discovery and CSS; perform bounded link checks only.
            try { await CheckLinksAsync(baseUri, body, http, logger, cancellationToken); } catch { }
        }
        else
        {
            var (schedule, seen) = await DiscoverResourcesAndBuildSchedule(baseUri, body, http, logger, cancellationToken);
            logger.WriteVerbose("[WEB] Discovered {0} resource candidates", schedule.Count);
            logger.WriteProgress("WEBSTATIC", "Fetch resource headers", 40.0, 2, 6);
            var (cssCandidates, hostCounts) = await FetchResourceHeadersAsync(schedule, http, logger, cancellationToken);
            logger.WriteVerbose("[WEB] CSS candidates: {0}", cssCandidates.Count);
            logger.WriteProgress("WEBSTATIC", "Process CSS", 55.0, 3, 6);
            await ProcessCssAsync(cssCandidates, seen, hostCounts, http, logger, cancellationToken);
            // Optional link checking (bounded depth/pages)
            try { await CheckLinksAsync(baseUri, body, http, logger, cancellationToken); } catch { }
            logger.WriteProgress("WEBSTATIC", "Enrich hosts (TLS/DNS)", 75.0, 4, 6);
            await EnrichHostsAsync(logger, cancellationToken);
            // Stamp TLS info onto existing requests where available
            try
            {
                foreach (var r in Requests)
                {
                    if (r == null || string.IsNullOrWhiteSpace(r.Host)) continue;
                    if (string.IsNullOrWhiteSpace(r.TlsProtocol) && Hosts.TryGetValue(r.Host, out var h) && h?.Tls != null)
                    {
                        r.TlsProtocol = h.Tls.Protocol.ToString();
                        r.TlsCipherSuite = h.Tls.CipherSuite;
                        try
                        {
                            r.TlsCertSubject = h.Tls.CertificateSubject;
                            r.TlsCertIssuer = h.Tls.CertificateIssuer;
                            r.TlsCertNotAfter = h.Tls.NotAfter;
                            r.TlsCertThumbprint = h.Tls.Certificate?.Thumbprint;
                        }
                        catch { }
                    }
                }
            }
            catch { }

            // Compute adjacency-based node stats and top redirect pairs
            try
            {
                var byId = new System.Collections.Generic.Dictionary<int, StaticRequest>();
                foreach (var r in Requests) { if (r != null) byId[r.Id] = r; }
                foreach (var r in Requests)
                {
                    if (r == null) continue;
                    if (RequestAdjacency.TryGetValue(r.Id, out var list))
                    {
                        r.ChildCount = list.Count;
                        int linkChildren = 0;
                        foreach (var cid in list) { if (byId.TryGetValue(cid, out var cr) && cr.SourceKind == ResourceSourceKind.Link) linkChildren++; }
                        r.LinkChildCount = linkChildren;
                    }
                    // Max link depth from here
                    var visited = new System.Collections.Generic.HashSet<int>();
                    int baseDepth = (r.SourceKind == ResourceSourceKind.Link) ? r.Depth : 0;
                    int maxAbsDepth = baseDepth;
                    void Dfs(int id)
                    {
                        if (!visited.Add(id)) return;
                        if (RequestAdjacency.TryGetValue(id, out var kids))
                        {
                            foreach (var cid in kids)
                            {
                                if (!byId.TryGetValue(cid, out var cr)) continue;
                                if (cr.SourceKind == ResourceSourceKind.Link)
                                {
                                    if (cr.Depth > maxAbsDepth) maxAbsDepth = cr.Depth;
                                }
                                Dfs(cid);
                            }
                        }
                    };
                    Dfs(r.Id);
                    r.MaxLinkDepthFromHere = System.Math.Max(0, maxAbsDepth - baseDepth);
                }
                // Top redirect pairs
                TopRedirectPairs.Clear();
                foreach (var stat in System.Linq.Enumerable.Take(System.Linq.Enumerable.OrderByDescending(RedirectPairs.Values, p => p.Count), 20))
                {
                    TopRedirectPairs.Add(stat);
                }
                TopLinkFanOut.Clear();
                foreach (var node in System.Linq.Enumerable.Take(System.Linq.Enumerable.OrderByDescending(Requests, r => r.LinkChildCount), 20))
                {
                    try { TopLinkFanOut.Add(new LinkFanOutNode { RequestId = node.Id, Url = node.FinalUrl ?? node.Url, LinkChildCount = node.LinkChildCount, FirstParty = node.FirstParty, Host = node.Host }); } catch { }
                }

            }
            catch { }
        }

        // 6) First/third-party classification + trackers
        foreach (var kv in Hosts)
        {
            kv.Value.FirstParty = !string.IsNullOrWhiteSpace(PrimaryRegistrableDomain) &&
                                   string.Equals(kv.Value.RegistrableDomain ?? kv.Key, PrimaryRegistrableDomain, StringComparison.OrdinalIgnoreCase);
            if (IsTracker(kv.Value.RegistrableDomain ?? kv.Key))
            {
                TrackersUsed.Add(kv.Value.RegistrableDomain ?? kv.Key);
            }
        }
        // Build structured tracker details after classification
        BuildTrackerDetails();
        // Broken resource list (status >= 400 or failed)
        try
        {
            BrokenResources.Clear();
            foreach (var r in Requests)
            {
                if (r == null) continue;
                var sc = r.StatusCode;
                if (sc >= 400 || sc == 0)
                {
                    var host = r.Host ?? (new Uri(r.FinalUrl ?? r.Url)).Host;
                    bool fp = false; try { fp = Hosts.TryGetValue(host, out var hh) ? hh.FirstParty : string.Equals(GetRegistrableDomain?.Invoke(host) ?? host, PrimaryRegistrableDomain ?? host, StringComparison.OrdinalIgnoreCase); } catch { }
                    string cat = CategoryKey(r.CategoryKind);
                    BrokenResources.Add(new BrokenResource
                    {
                        Url = r.Url,
                        FinalUrl = r.FinalUrl,
                        StatusCode = sc,
                        Host = host,
                        Category = cat,
                        Source = r.Source,
                        Referrer = r.Referrer,
                        FirstParty = fp
                    });
                }
            }
        }
        catch { }
            // Compute host-derived stats (top headers, percents)
            try
            {
                foreach (var kv in Hosts)
                {
                    var h = kv.Value;
                    // Top headers by occurrence count
                    h.HeaderDistinctCount = h.HeaderCounts?.Count ?? 0;
                    h.TopHeaders.Clear();
                    if (h.HeaderCounts != null && h.HeaderCounts.Count > 0)
                    {
                        foreach (var pair in System.Linq.Enumerable.Take(System.Linq.Enumerable.OrderByDescending(h.HeaderCounts, p => p.Value), 12))
                        {
                            h.TopHeaders.Add(new HeaderStat { Name = pair.Key, Count = pair.Value });
                        }
                    }
                    // Derived percents
                    var totalCache = h.CacheableResponses + h.NonCacheableResponses;
                    if (totalCache > 0) h.CacheablePercent = (int)System.Math.Round(100.0 * h.CacheableResponses / (double)totalCache);
                    var totalCL = h.ResponsesWithContentLength + h.ResponsesWithoutContentLength;
                    if (totalCL > 0) h.ContentLengthPresentPercent = (int)System.Math.Round(100.0 * h.ResponsesWithContentLength / (double)totalCL);
                    if (h.AgeHeaderSamples > 0) h.AgeHeaderSecondsAvg = h.AgeHeaderSecondsSum / (double)h.AgeHeaderSamples;
                    if (h.LinkRedirectSamples > 0) h.LinkRedirectHopAvg = h.LinkRedirectHopSum / (double)h.LinkRedirectSamples;
                }
            }
            catch { }

            logger?.WriteProgress("WEBSTATIC", "Apply detections", 90.0, 5, 6);
            // 7) Apply path/domain/body rules (typed + optional JSON)
            TechSignatureCatalog.ApplyPathsDomainsBody(Requests, Hosts, MainHttpAnalysis?.Body, GetRegistrableDomain, TechDetections, TechDetails);
        // Optional JSON extension rules for paths/domains/body
        ApplyPathAndDomainRules();
        // 8) Lightweight DNS TXT detections for verification records
        await ApplyDnsTechDetections(baseUri.Host, cancellationToken).ConfigureAwait(false);
        // 9) Ensure every TechDetections entry has provenance in TechDetails
        EnsureTechDetailsForAllDetections(MainHttpAnalysis?.Body, MainHttpAnalysis);
        logger?.WriteVerbose("[WEB] Hosts: {0}; Requests: {1}; Tech: {2}; Trackers: {3}", Hosts.Count, Requests.Count, TechDetections.Count, TrackersUsed.Count);
        logger?.WriteProgress("WEBSTATIC", "Done", 100.0, 6, 6);
        logger?.WriteVerbose("[WEB] Static scan completed: {0}", url);
    }

    /// <summary>
    /// Applies heuristic detections from headers/body beyond the rules (e.g., server/cookie hints and generator meta).
    /// </summary>
    private void DetectTechFromHeadersAndBody(HttpAnalysis main, string? body)
    {
        ApplyHeuristicDetections(main, body);
    }
    // DNS TXT verification handling moved to partial (WebStaticScanAnalysis.Dns.cs)
}
