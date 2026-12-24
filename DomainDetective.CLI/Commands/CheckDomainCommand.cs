using DomainDetective.Reports.Console;
using DomainDetective;
using DnsClientX;
using PortScanProfile = DomainDetective.PortScanProfileDefinition.PortScanProfile;
using System.IO;
using System.Linq;
using System.Threading;
using System.Text.Json;
using DomainDetective.Helpers;

namespace DomainDetective.CLI;

/// <summary>
/// Performs health checks against specified domains.
/// </summary>
internal sealed class CheckDomainCommand {
    /// <inheritdoc/>
    public async Task<int> ExecuteAsync(CheckDomainSettings settings, CancellationToken cancellationToken) {
        DnsEndpoint[]? dnsEndpoints = CommandUtilities.ParseDnsEndpoints(settings.DnsEndpoints);
        if (settings.Smime != null) {
            RequireFile(settings.Smime, "S/MIME certificate");
            var smime = new SmimeCertificateAnalysis();
            smime.AnalyzeFile(settings.Smime.FullName);
            Write(smime, () => Terminal.Write(EvidenceConsoleView.Build(smime, settings.Smime.Name)), settings);
            return ExitCode.Success;
        }
        if (settings.Cert != null) {
            RequireFile(settings.Cert, "Certificate");
            var certificate = new CertificateAnalysis { SkipRevocation = settings.SkipRevocation };
            await certificate.AnalyzeCertificate(CertificateLoaderCompat.LoadCertificateFromFile(settings.Cert.FullName));
            Write(certificate, () => {
                var view = DomainDetective.Views.Converters.Convert(certificate);
                // A certificate from a file has no host to file it under.
                view.Subject ??= "certificate";
                SecurityReportView.WriteCheck(view, settings.Cert.Name);
                CliHelpers.ShowCertificateChainTable("Certificate chain", certificate);
            }, settings);
            return ExitCode.Success;
        }
        string? page = !string.IsNullOrWhiteSpace(settings.WebScanStatic) ? settings.WebScanStatic : settings.WebScan;
        if (!string.IsNullOrWhiteSpace(page)) {
            return await ScanPageAsync(page.Trim(), settings, dnsEndpoints, cancellationToken);
        }
        if (settings.Domains.Length == 0) {
            throw new CliUsageException("Name at least one domain to check, or use --cert, --smime or --webscan.");
        }

        HealthCheckType[] selected = CommandUtilities.ParseDomainChecks(settings.Checks, out var invalidChecks, out var unsupportedChecks);
        if (invalidChecks.Count > 0) {
            throw new CliUsageException($"Unknown --checks value(s): {string.Join(", ", invalidChecks)}. Use: {string.Join(", ", CommandUtilities.DomainCheckNames)}.");
        }
        if (unsupportedChecks.Count > 0) {
            throw new CliUsageException($"These checks need other input than a domain and cannot be used with 'check': {string.Join(", ", unsupportedChecks)}.");
        }

        return await CommandUtilities.RunChecks(
            settings.Domains.Select(CliHelpers.ToAscii).ToArray(),
            selected.Length > 0 ? selected : null,
            settings.CheckHttp,
            settings.CheckWeb,
            settings.CheckTakeover,
            settings.AutodiscoverEndpoints,
            settings.Json,
            settings.Summary,
            settings.SubdomainPolicy,
            settings.Unicode,
            ParsePorts(settings.DanePorts),
            !settings.NoProgress,
            settings.SkipRevocation,
            ParsePortProfiles(settings.PortProfiles),
            dnsEndpoint: settings.DnsEndpoint,
            dnsEndpoints: dnsEndpoints,
            multiResolverStrategy: settings.MultiResolverStrategy,
            multiResolverMaxParallelism: settings.MultiResolverMaxParallelism,
            subdomainsMaxResolutionChecks: settings.SubdomainsMaxResolutionChecks,
            subdomainsResolutionConcurrency: settings.SubdomainsResolutionConcurrency,
            subdomainsResolutionMinIntervalMs: settings.SubdomainsResolutionMinIntervalMs,
            details: settings.Details,
            browse: settings.Browse,
            cancellationToken: cancellationToken);
    }

    private static async Task<int> ScanPageAsync(string page, CheckDomainSettings settings, DnsEndpoint[]? dnsEndpoints, CancellationToken cancellationToken) {
        using var health = new DomainHealthCheck(settings.DnsEndpoint) { Progress = false, Verbose = false };
        if (dnsEndpoints != null) {
            health.DnsEndpoints.Clear();
            health.DnsEndpoints.AddRange(dnsEndpoints);
            health.MultiResolverStrategy = settings.MultiResolverStrategy;
            health.MultiResolverMaxParallelism = settings.MultiResolverMaxParallelism;
        }
        var scan = health.WebStaticScanAnalysis;
        scan.Timeout = TimeSpan.FromSeconds(Math.Max(1, settings.WebScanMaxSeconds));
        scan.MaxResources = Math.Max(1, settings.WebScanMaxResources);
        scan.DiscoveryConcurrency = Math.Max(0, settings.WebScanDiscoveryThreads);
        scan.CssConcurrency = Math.Max(0, settings.WebScanCssThreads);
        scan.TlsConcurrency = Math.Max(0, settings.WebScanTlsThreads);
        scan.DnsConcurrency = Math.Max(0, settings.WebScanDnsThreads);
        scan.RespectRobots = settings.WebScanRespectRobots;
        scan.SkipThirdParty = settings.WebScanFirstPartyOnly;
        scan.FollowLinks = settings.WebScanFollowLinks;
        scan.LinkMaxDepth = Math.Max(0, settings.WebScanLinkMaxDepth);
        scan.LinkMaxPages = Math.Max(1, settings.WebScanLinkMaxPages);
        scan.LinkFirstPartyOnly = settings.WebScanLinkFirstPartyOnly || scan.LinkFirstPartyOnly;
        scan.LinkConcurrency = Math.Max(0, settings.WebScanLinkThreads);
        scan.LinkOnly = settings.WebScanLinkOnly;
        if (!string.IsNullOrWhiteSpace(settings.TechRules)) {
            scan.TechRulesPath = settings.TechRules;
        }

        bool hasScheme = Uri.TryCreate(page, UriKind.Absolute, out Uri? address) && (address.Scheme == Uri.UriSchemeHttp || address.Scheme == Uri.UriSchemeHttps);
        // A bare name starts at http so that the redirect to https is part of what is examined.
        string url = hasScheme ? page : $"http://{page}";
        try {
            await health.VerifyWebStaticScan(url, cancellationToken);
        } catch (Exception ex) when (!hasScheme && ex is not OperationCanceledException) {
            url = $"https://{page}";
            await health.VerifyWebStaticScan(url, cancellationToken);
        }
        var result = DomainDetective.Views.Converters.Convert(health.WebStaticScanAnalysis);
        Write(result, () => SecurityReportView.WriteCheck(result, url), settings);
        return ExitCode.Success;
    }

    private static void Write(object result, Action show, CheckDomainSettings settings) {
        if (settings.Json) {
            Console.WriteLine(JsonSerializer.Serialize(result, JsonOptions.Default));
        } else {
            show();
        }
    }

    private static void RequireFile(FileInfo file, string kind) {
        if (!file.Exists) {
            throw new FileNotFoundException($"{kind} file not found: {file.FullName}", file.FullName);
        }
    }

    private static string[] Split(string? text) =>
        (text ?? string.Empty).Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);

    private static int[]? ParsePorts(string? text) {
        int[] ports = Split(text).Select(static port => int.TryParse(port, out int value) && value is > 0 and <= 65535
            ? value : throw new CliUsageException($"--dane-ports takes port numbers from 1 to 65535, not '{port}'.")).ToArray();
        return ports.Length == 0 ? null : ports;
    }

    private static PortScanProfile[]? ParsePortProfiles(string? text) {
        PortScanProfile[] profiles = Split(text).Select(static name => Enum.TryParse(name, true, out PortScanProfile value) && Enum.IsDefined(value)
            ? value : throw new CliUsageException($"Unknown --port-profiles value '{name}'. Use: {string.Join(", ", CommandUtilities.PortProfileNames)}.")).ToArray();
        return profiles.Length == 0 ? null : profiles;
    }
}
