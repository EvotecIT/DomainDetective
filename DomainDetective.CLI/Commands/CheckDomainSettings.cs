using System.IO;
using DnsClientX;

namespace DomainDetective.CLI;

/// <summary>
/// Settings for <see cref="CheckDomainCommand"/>.
/// </summary>
internal sealed class CheckDomainSettings {
    /// <summary>Domains to analyze.</summary>
    public string[] Domains { get; set; } = Array.Empty<string>();

    /// <summary>Comma separated list of checks.</summary>
    public string[] Checks { get; set; } = Array.Empty<string>();

    /// <summary>Perform plain HTTP check.</summary>
    public bool CheckHttp { get; set; }

    /// <summary>Perform HTTPS web checks (cert + headers/mixed-content).</summary>
    public bool CheckWeb { get; set; }

    /// <summary>Check for takeover vulnerable CNAMEs.</summary>
    public bool CheckTakeover { get; set; }

    /// <summary>Output Autodiscover HTTP endpoints.</summary>
    public bool AutodiscoverEndpoints { get; set; }

    /// <summary>Show condensed summary instead of full results.</summary>
    public bool Summary { get; set; }

    /// <summary>Show everything each check collected instead of the report.</summary>
    public bool Details { get; set; }

    /// <summary>Open the report to look through the checks and their evidence.</summary>
    public bool Browse { get; set; }

    /// <summary>Output JSON to the console.</summary>
    public bool Json { get; set; }

    /// <summary>Show output using Unicode characters.</summary>
    public bool Unicode { get; set; }

    /// <summary>Evaluate subdomain policy on DMARC record.</summary>
    public bool SubdomainPolicy { get; set; }

    /// <summary>Comma separated list of ports for DANE checks.</summary>
    public string? DanePorts { get; set; }

    /// <summary>Comma separated list of port scan profiles.</summary>
    public string? PortProfiles { get; set; }

    /// <summary>Path to S/MIME certificate.</summary>
    public FileInfo? Smime { get; set; }

    /// <summary>Path to certificate to analyze.</summary>
    public FileInfo? Cert { get; set; }

    /// <summary>Suppress progress output.</summary>
    public bool NoProgress { get; set; }

    /// <summary>Skip certificate revocation checks.</summary>
    public bool SkipRevocation { get; set; }

    // Static web scan options
    /// <summary>Run a static (no-browser) web scan for a specific URL.</summary>
    public string? WebScanStatic { get; set; }
    /// <summary>Alias for --webscan-static.</summary>
    public string? WebScan { get; set; }

    /// <summary>Time budget for web scan in seconds (default 30).</summary>
    public int WebScanMaxSeconds { get; set; } = 30;

    /// <summary>Maximum number of resources to fetch (default 300).</summary>
    public int WebScanMaxResources { get; set; } = 300;

    /// <summary>Optional path to tech-detection rules JSON file.</summary>
    public string? TechRules { get; set; }

    // Concurrency tuning for static web scan
    /// <summary>Max parallel discovery (HEAD/GET) requests; 0 defers to default.</summary>
    public int WebScanDiscoveryThreads { get; set; } = 0;

    /// <summary>Max parallel CSS fetch/parse threads; 0 defers to default.</summary>
    public int WebScanCssThreads { get; set; } = 0;

    /// <summary>Max parallel TLS probes; 0 defers to default.</summary>
    public int WebScanTlsThreads { get; set; } = 0;

    /// <summary>Max parallel DNS/RDAP enrichments; 0 defers to default.</summary>
    public int WebScanDnsThreads { get; set; } = 0;

    /// <summary>Respect robots.txt Disallow/Allow rules during discovery.</summary>
    public bool WebScanRespectRobots { get; set; }

    /// <summary>Skip third-party resources (first-party only crawl).</summary>
    public bool WebScanFirstPartyOnly { get; set; }

    // Link check controls for web scan
    /// <summary>Follow anchor links and check them (bounded).</summary>
    public bool WebScanFollowLinks { get; set; }

    /// <summary>Maximum link depth to follow.</summary>
    public int WebScanLinkMaxDepth { get; set; } = 0;

    /// <summary>Maximum number of link pages to check.</summary>
    public int WebScanLinkMaxPages { get; set; } = 100;

    /// <summary>Restrict link checking to first-party only.</summary>
    public bool WebScanLinkFirstPartyOnly { get; set; }

    /// <summary>Parallel threads for link checks; 0 defers to discovery threads.</summary>
    public int WebScanLinkThreads { get; set; } = 0;

    /// <summary>Link-only mode: skip static resource discovery and only check links.</summary>
    public bool WebScanLinkOnly { get; set; }

    /// <summary>Primary DNS endpoint used for resolver queries.</summary>
    public DnsEndpoint DnsEndpoint { get; set; } = DnsEndpoint.System;

    /// <summary>Optional list of DNS endpoints to use (multi-resolver). Use multiple flags or comma-separated values.</summary>
    public string[] DnsEndpoints { get; set; } = Array.Empty<string>();

    /// <summary>Strategy used when multiple DNS endpoints are provided.</summary>
    public MultiResolverStrategy MultiResolverStrategy { get; set; } = MultiResolverStrategy.FirstSuccess;

    /// <summary>Maximum number of resolvers to query in parallel (null = all).</summary>
    public int? MultiResolverMaxParallelism { get; set; }

    /// <summary>Maximum number of subdomains to verify for DNS resolution (null = default).</summary>
    public int? SubdomainsMaxResolutionChecks { get; set; }

    /// <summary>Maximum number of concurrent DNS checks for subdomain resolution verification (null = default).</summary>
    public int? SubdomainsResolutionConcurrency { get; set; }

    /// <summary>Minimum interval between DNS queries during subdomain resolution verification, in milliseconds (null = default).</summary>
    public int? SubdomainsResolutionMinIntervalMs { get; set; }
}
