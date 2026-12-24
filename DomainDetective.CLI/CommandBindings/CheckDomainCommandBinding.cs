namespace DomainDetective.CLI;

internal static partial class CommandBindings {
    internal static Command CreateCheckDomain() {
        var command = new Command("check", "Check one or more domains and show what to fix.") { Group = "Scan and report" };
        command.Examples.Add(new CommandExample("DomainDetective check example.com"));
        command.Examples.Add(new CommandExample("DomainDetective check example.com --checks SPF,DKIM,DMARC --json"));
        command.Examples.Add(new CommandExample("DomainDetective check --cert ./server.cer"));
        command.Examples.Add(new CommandExample("DomainDetective check example.com --checks autodiscover"));
        command.Examples.Add(new CommandExample("DomainDetective check example.com --port-profiles radius"));
        var binding = new CommandBinding<CheckDomainSettings>(command);
        binding.ListArgument<string>("domains", "Domains to check.", required: false, (s, v) => s.Domains = v.ToArray());
        binding.Option(new[] { "--checks" }, "Comma separated list of checks.", "checks", s => s.Checks, (s, v) => s.Checks = v);
        binding.Option(new[] { "--check-http" }, "Perform plain HTTP check.", null, s => s.CheckHttp, (s, v) => s.CheckHttp = v);
        binding.Option(new[] { "--check-web" }, "Perform HTTPS web checks (cert + headers/mixed-content).", null, s => s.CheckWeb, (s, v) => s.CheckWeb = v);
        binding.Option(new[] { "--check-takeover" }, "Check for takeover vulnerable CNAMEs.", null, s => s.CheckTakeover, (s, v) => s.CheckTakeover = v);
        binding.Option(new[] { "--autodiscover-endpoints" }, "Output Autodiscover HTTP endpoints.", null, s => s.AutodiscoverEndpoints, (s, v) => s.AutodiscoverEndpoints = v);
        binding.Option(new[] { "--summary" }, "Show one line per check instead of the report.", null, s => s.Summary, (s, v) => s.Summary = v);
        binding.Option(new[] { "--details" }, "Show everything each check collected instead of the report.", null, s => s.Details, (s, v) => s.Details = v);
        binding.Option(new[] { "--browse" }, "Open the report to look through the checks and their evidence. Prints the report when there is no terminal.", null, s => s.Browse, (s, v) => s.Browse = v);
        binding.Option(new[] { "--json" }, "Output JSON to the console.", null, s => s.Json, (s, v) => s.Json = v);
        binding.Option(new[] { "--unicode" }, "Show output using Unicode characters.", null, s => s.Unicode, (s, v) => s.Unicode = v);
        binding.Option(new[] { "--subdomain-policy" }, "Evaluate subdomain policy on DMARC record.", null, s => s.SubdomainPolicy, (s, v) => s.SubdomainPolicy = v);
        binding.Option(new[] { "--dane-ports" }, "Comma separated list of ports for DANE checks.", "ports", s => s.DanePorts, (s, v) => s.DanePorts = v);
        binding.Option(new[] { "--port-profiles" }, "Comma separated list of port scan profiles.", "profiles", s => s.PortProfiles, (s, v) => s.PortProfiles = v);
        binding.Option(new[] { "--smime" }, "Path to S/MIME certificate.", "path", s => s.Smime, (s, v) => s.Smime = v);
        binding.Option(new[] { "--cert" }, "Path to certificate to analyze.", "path", s => s.Cert, (s, v) => s.Cert = v);
        binding.Option(new[] { "--no-progress" }, "Suppress progress output.", null, s => s.NoProgress, (s, v) => s.NoProgress = v);
        binding.Option(new[] { "--skip-revocation" }, "Skip certificate revocation checks.", null, s => s.SkipRevocation, (s, v) => s.SkipRevocation = v);
        binding.Option(new[] { "--webscan-static" }, "Run a static (no-browser) web scan for a specific URL.", "url", s => s.WebScanStatic, (s, v) => s.WebScanStatic = v);
        binding.Option(new[] { "--webscan" }, "Alias for --webscan-static.", "url", s => s.WebScan, (s, v) => s.WebScan = v);
        binding.Option(new[] { "--webscan-max-seconds" }, "Time budget for web scan in seconds (default 30).", "seconds", s => s.WebScanMaxSeconds, (s, v) => s.WebScanMaxSeconds = v);
        binding.Option(new[] { "--webscan-max-resources" }, "Maximum number of resources to fetch (default 300).", "n", s => s.WebScanMaxResources, (s, v) => s.WebScanMaxResources = v);
        binding.Option(new[] { "--techrules" }, "Optional path to tech-detection rules JSON file.", "path", s => s.TechRules, (s, v) => s.TechRules = v);
        binding.Option(new[] { "--webscan-discovery-threads" }, "Max parallel discovery (HEAD/GET) requests; 0 defers to default.", "n", s => s.WebScanDiscoveryThreads, (s, v) => s.WebScanDiscoveryThreads = v);
        binding.Option(new[] { "--webscan-css-threads" }, "Max parallel CSS fetch/parse threads; 0 defers to default.", "n", s => s.WebScanCssThreads, (s, v) => s.WebScanCssThreads = v);
        binding.Option(new[] { "--webscan-tls-threads" }, "Max parallel TLS probes; 0 defers to default.", "n", s => s.WebScanTlsThreads, (s, v) => s.WebScanTlsThreads = v);
        binding.Option(new[] { "--webscan-dns-threads" }, "Max parallel DNS/RDAP enrichments; 0 defers to default.", "n", s => s.WebScanDnsThreads, (s, v) => s.WebScanDnsThreads = v);
        binding.Option(new[] { "--webscan-respect-robots" }, "Respect robots.txt Disallow/Allow rules during discovery.", null, s => s.WebScanRespectRobots, (s, v) => s.WebScanRespectRobots = v);
        binding.Option(new[] { "--webscan-first-party-only" }, "Skip third-party resources (first-party only crawl).", null, s => s.WebScanFirstPartyOnly, (s, v) => s.WebScanFirstPartyOnly = v);
        binding.Option(new[] { "--webscan-follow-links" }, "Follow anchor links and check them (bounded).", null, s => s.WebScanFollowLinks, (s, v) => s.WebScanFollowLinks = v);
        binding.Option(new[] { "--webscan-link-max-depth" }, "Maximum link depth to follow.", "n", s => s.WebScanLinkMaxDepth, (s, v) => s.WebScanLinkMaxDepth = v);
        binding.Option(new[] { "--webscan-link-max-pages" }, "Maximum number of link pages to check.", "n", s => s.WebScanLinkMaxPages, (s, v) => s.WebScanLinkMaxPages = v);
        binding.Option(new[] { "--webscan-link-first-party-only" }, "Restrict link checking to first-party only.", null, s => s.WebScanLinkFirstPartyOnly, (s, v) => s.WebScanLinkFirstPartyOnly = v);
        binding.Option(new[] { "--webscan-link-threads" }, "Parallel threads for link checks; 0 defers to discovery threads.", "n", s => s.WebScanLinkThreads, (s, v) => s.WebScanLinkThreads = v);
        binding.Option(new[] { "--webscan-link-only" }, "Link-only mode: skip static resource discovery and only check links.", null, s => s.WebScanLinkOnly, (s, v) => s.WebScanLinkOnly = v);
        binding.Option(new[] { "--dns-endpoint" }, "Primary DNS endpoint used for resolver queries.", "endpoint", s => s.DnsEndpoint, (s, v) => s.DnsEndpoint = v);
        binding.Option(new[] { "--dns-endpoints" }, "Optional list of DNS endpoints to use (multi-resolver). Use multiple flags or comma-separated values.", "endpoints", s => s.DnsEndpoints, (s, v) => s.DnsEndpoints = v);
        binding.Option(new[] { "--dns-strategy" }, "Strategy used when multiple DNS endpoints are provided.", "strategy", s => s.MultiResolverStrategy, (s, v) => s.MultiResolverStrategy = v);
        binding.Option(new[] { "--dns-endpoints-parallelism" }, "Maximum number of resolvers to query in parallel (null = all).", "n", s => s.MultiResolverMaxParallelism, (s, v) => s.MultiResolverMaxParallelism = v);
        binding.Option(new[] { "--subdomains-max-resolution-checks" }, "Maximum number of subdomains to verify for DNS resolution (null = default).", "n", s => s.SubdomainsMaxResolutionChecks, (s, v) => s.SubdomainsMaxResolutionChecks = v);
        binding.Option(new[] { "--subdomains-resolution-concurrency" }, "Maximum number of concurrent DNS checks for subdomain resolution verification (null = default).", "n", s => s.SubdomainsResolutionConcurrency, (s, v) => s.SubdomainsResolutionConcurrency = v);
        binding.Option(new[] { "--subdomains-resolution-min-interval-ms" }, "Minimum interval between DNS queries during subdomain resolution verification, in milliseconds (null = default).", "ms", s => s.SubdomainsResolutionMinIntervalMs, (s, v) => s.SubdomainsResolutionMinIntervalMs = v);
        binding.SetAction((context, settings) => new CheckDomainCommand().ExecuteAsync(settings, context.CancellationToken));
        return command;
    }
}
