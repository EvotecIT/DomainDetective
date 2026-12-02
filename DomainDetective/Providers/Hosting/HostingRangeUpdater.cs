using DomainDetective.IpIntelligence;
using DomainDetective.Providers.Endpoint;
using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.IO.Compression;
using System.Linq;
using System.Net.Http;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;

namespace DomainDetective.Providers.Hosting;

/// <summary>Settings for <see cref="HostingRangeUpdater"/>.</summary>
public sealed class HostingRangeUpdateOptions {
    /// <summary>HTTP client for downloads. Defaults to <see cref="SharedHttpClient.Instance"/>.</summary>
    public HttpClient? HttpClient { get; set; }

    /// <summary>
    /// URL of the Azure <c>ServiceTags_Public_*.json</c> file. Microsoft publishes a new file name every week, so by
    /// default it is read from the download details page; set this when that page changes or is unreachable.
    /// </summary>
    public string? AzureServiceTagsUrl { get; set; }
}

/// <summary>Result of <see cref="HostingRangeUpdater.UpdateAsync"/>.</summary>
public sealed class HostingRangeUpdateResult {
    /// <summary>Path of the written file.</summary>
    public string Path { get; init; } = string.Empty;

    /// <summary>Published ranges written, per provider.</summary>
    public IReadOnlyDictionary<string, int> RangesByProvider { get; init; } = new Dictionary<string, int>();

    /// <summary>The written catalog, loaded to check it; ready to use.</summary>
    public HostingRangeCatalog Catalog { get; init; } = null!;
}

/// <summary>
/// Downloads the address ranges cloud, CDN and hosting providers publish (AWS, Google Cloud, Microsoft Azure, Oracle
/// Cloud, Cloudflare, Fastly, Akamai, DigitalOcean and Linode) and writes them in the <see cref="HostingRangeCatalog"/>
/// format. The previous file is replaced only after every source downloaded and parsed.
/// </summary>
public static class HostingRangeUpdater {
    /// <summary>Details page that links the current Azure public service-tag file.</summary>
    public const string AzureServiceTagsPage = "https://www.microsoft.com/en-us/download/details.aspx?id=56519";

    private const string Aws = "https://ip-ranges.amazonaws.com/ip-ranges.json";
    private const string GoogleCloud = "https://www.gstatic.com/ipranges/cloud.json";
    private const string CloudflareV4 = "https://www.cloudflare.com/ips-v4";
    private const string CloudflareV6 = "https://www.cloudflare.com/ips-v6";
    private const string Fastly = "https://api.fastly.com/public-ip-list";
    private const string AkamaiV4 = "https://techdocs.akamai.com/property-manager/pdfs/akamai_ipv4_CIDRs.txt";
    private const string AkamaiV6 = "https://techdocs.akamai.com/property-manager/pdfs/akamai_ipv6_CIDRs.txt";
    private const string Oracle = "https://docs.oracle.com/en-us/iaas/tools/public_ip_ranges.json";
    private const string DigitalOcean = "https://digitalocean.com/geo/google.csv";
    private const string Linode = "https://geoip.linode.com/";

    /// <summary>
    /// Networks the providers announce, used only when no published range matches. Hosting companies that publish
    /// no range list appear only here.
    /// </summary>
    private static readonly (int Asn, string Provider, HostingKind Kind)[] AutonomousSystems = {
        (16509, "Amazon Web Services", HostingKind.Cloud), (14618, "Amazon Web Services", HostingKind.Cloud),
        (15169, "Google Cloud", HostingKind.Cloud), (396982, "Google Cloud", HostingKind.Cloud),
        (8075, "Microsoft", HostingKind.Cloud),
        (31898, "Oracle Cloud", HostingKind.Cloud),
        (13335, "Cloudflare", HostingKind.Cdn), (209242, "Cloudflare", HostingKind.Cdn),
        (54113, "Fastly", HostingKind.Cdn),
        (20940, "Akamai", HostingKind.Cdn), (16625, "Akamai", HostingKind.Cdn), (32787, "Akamai", HostingKind.Cdn),
        (63949, "Linode (Akamai Cloud)", HostingKind.Cloud),
        (14061, "DigitalOcean", HostingKind.Cloud),
        (16276, "OVHcloud", HostingKind.Hosting), (24940, "Hetzner", HostingKind.Hosting),
        (20473, "Vultr", HostingKind.Hosting), (51167, "Contabo", HostingKind.Hosting)
    };

    /// <summary>Downloads every source and writes the catalog to <paramref name="outputPath"/> (gzip when it ends in <c>.gz</c>).</summary>
    /// <param name="outputPath">File to write, for example a copy of <c>hosting_ranges.tsv.gz</c> in an application data folder.</param>
    /// <param name="options">Download settings.</param>
    /// <param name="cancellationToken">Cancellation token.</param>
    public static async Task<HostingRangeUpdateResult> UpdateAsync(string outputPath, HostingRangeUpdateOptions? options = null, CancellationToken cancellationToken = default) {
        if (string.IsNullOrWhiteSpace(outputPath)) {
            throw new ArgumentNullException(nameof(outputPath));
        }
        HttpClient client = options?.HttpClient ?? SharedHttpClient.Instance;
        string azureUrl = options?.AzureServiceTagsUrl ?? await ResolveAzureServiceTagsUrlAsync(client, cancellationToken).ConfigureAwait(false);

        var sources = new HostingRangeSources {
            Aws = await GetAsync(client, Aws, cancellationToken).ConfigureAwait(false),
            GoogleCloud = await GetAsync(client, GoogleCloud, cancellationToken).ConfigureAwait(false),
            Azure = await GetAsync(client, azureUrl, cancellationToken).ConfigureAwait(false),
            AzureUrl = azureUrl,
            Oracle = await GetAsync(client, Oracle, cancellationToken).ConfigureAwait(false),
            Cloudflare = await GetPrefixListAsync(client, CloudflareV4, ipv6: false, cancellationToken).ConfigureAwait(false) + "\n" +
                await GetPrefixListAsync(client, CloudflareV6, ipv6: true, cancellationToken).ConfigureAwait(false),
            Fastly = await GetAsync(client, Fastly, cancellationToken).ConfigureAwait(false),
            Akamai = await GetPrefixListAsync(client, AkamaiV4, ipv6: false, cancellationToken).ConfigureAwait(false) + "\n" +
                await GetPrefixListAsync(client, AkamaiV6, ipv6: true, cancellationToken).ConfigureAwait(false),
            DigitalOcean = await GetAsync(client, DigitalOcean, cancellationToken).ConfigureAwait(false),
            Linode = await GetAsync(client, Linode, cancellationToken).ConfigureAwait(false)
        };

        string text = Build(sources, DateTimeOffset.UtcNow, out Dictionary<string, int> counts);
        HostingRangeCatalog catalog = HostingRangeCatalog.Parse(new StringReader(text));

        string directory = Path.GetDirectoryName(Path.GetFullPath(outputPath)) ?? ".";
        Directory.CreateDirectory(directory);
        string staging = Path.Combine(directory, "." + Path.GetFileName(outputPath) + "." + Guid.NewGuid().ToString("N"));
        try {
            using (var file = new FileStream(staging, FileMode.CreateNew, FileAccess.Write)) {
                Stream stream = outputPath.EndsWith(".gz", StringComparison.OrdinalIgnoreCase) ? new GZipStream(file, CompressionLevel.Optimal) : file;
                using var writer = new StreamWriter(stream, new UTF8Encoding(false));
                writer.Write(text);
            }
            IpDatasets.Swap(staging, outputPath, directory: false);
        } finally {
            if (File.Exists(staging)) {
                File.Delete(staging);
            }
        }
        return new HostingRangeUpdateResult { Path = outputPath, RangesByProvider = counts, Catalog = catalog };
    }

    /// <summary>Reads the current Azure public service-tag file URL from <see cref="AzureServiceTagsPage"/>.</summary>
    /// <param name="client">HTTP client.</param>
    /// <param name="cancellationToken">Cancellation token.</param>
    public static async Task<string> ResolveAzureServiceTagsUrlAsync(HttpClient client, CancellationToken cancellationToken = default) {
        if (client == null) {
            throw new ArgumentNullException(nameof(client));
        }
        string page = await GetAsync(client, AzureServiceTagsPage, cancellationToken).ConfigureAwait(false);
        return FindAzureServiceTagsUrl(page)
            ?? throw new InvalidDataException($"{AzureServiceTagsPage} no longer links a ServiceTags_Public file; pass {nameof(HostingRangeUpdateOptions.AzureServiceTagsUrl)}.");
    }

    internal static string? FindAzureServiceTagsUrl(string page) {
        Match match = Regex.Match(page ?? string.Empty, @"https://download\.microsoft\.com/download/[^""'\s<>]+/ServiceTags_Public_\d{8}\.json", RegexOptions.IgnoreCase);
        return match.Success ? match.Value : null;
    }

    /// <summary>The downloaded source documents.</summary>
    internal sealed class HostingRangeSources {
        internal string Aws = string.Empty;
        internal string GoogleCloud = string.Empty;
        internal string Azure = string.Empty;
        internal string AzureUrl = string.Empty;
        internal string Oracle = string.Empty;
        internal string Cloudflare = string.Empty;
        internal string Fastly = string.Empty;
        internal string Akamai = string.Empty;
        internal string DigitalOcean = string.Empty;
        internal string Linode = string.Empty;
    }

    /// <summary>Builds the catalog text from the source documents. Throws when a source looks truncated.</summary>
    internal static string Build(HostingRangeSources sources, DateTimeOffset generated, out Dictionary<string, int> counts) {
        var lines = new List<string>();
        var perProvider = new Dictionary<string, int>(StringComparer.Ordinal);
        void Add(string cidr, string provider, HostingKind kind, string service, string region) {
            if (!IpCidrRange.TryParse(cidr, out _)) {
                return;
            }
            lines.Add(string.Join("\t", cidr.Trim(), provider, kind.ToString(), Clean(service), Clean(region)));
            perProvider[provider] = perProvider.TryGetValue(provider, out int n) ? n + 1 : 1;
        }
        void Require(string provider, int minimum) {
            if (!perProvider.TryGetValue(provider, out int n) || n < minimum) {
                throw new InvalidDataException($"The {provider} range list did not contain the expected prefixes ({n} found).");
            }
        }

        // AWS lists most prefixes twice, as AMAZON and under the service using them; keep the service entry.
        using (JsonDocument aws = JsonDocument.Parse(sources.Aws)) {
            var entries = new List<(string Cidr, string Service, string Region)>();
            foreach (var (array, field) in new[] { ("prefixes", "ip_prefix"), ("ipv6_prefixes", "ipv6_prefix") }) {
                if (!aws.RootElement.TryGetProperty(array, out JsonElement items)) {
                    continue;
                }
                foreach (JsonElement item in items.EnumerateArray()) {
                    entries.Add((Text(item, field), Text(item, "service"), Text(item, "region")));
                }
            }
            foreach (var group in entries.GroupBy(static e => e.Cidr, StringComparer.OrdinalIgnoreCase)) {
                var specific = group.Where(static e => !string.Equals(e.Service, "AMAZON", StringComparison.OrdinalIgnoreCase)).ToList();
                var chosen = specific.Count > 0 ? specific : group.Take(1).ToList();
                foreach (var entry in chosen.GroupBy(static e => e.Service, StringComparer.Ordinal).Select(static g => g.First()).OrderBy(static e => e.Service, StringComparer.Ordinal)) {
                    HostingKind kind = entry.Service.StartsWith("CLOUDFRONT", StringComparison.OrdinalIgnoreCase) ? HostingKind.Cdn : HostingKind.Cloud;
                    Add(entry.Cidr, "Amazon Web Services", kind,
                        string.Equals(entry.Service, "AMAZON", StringComparison.OrdinalIgnoreCase) ? string.Empty : entry.Service,
                        string.Equals(entry.Region, "GLOBAL", StringComparison.OrdinalIgnoreCase) ? string.Empty : entry.Region);
                }
            }
        }
        Require("Amazon Web Services", 1000);

        using (JsonDocument google = JsonDocument.Parse(sources.GoogleCloud)) {
            foreach (JsonElement prefix in google.RootElement.GetProperty("prefixes").EnumerateArray()) {
                string cidr = Text(prefix, "ipv4Prefix");
                if (cidr.Length == 0) {
                    cidr = Text(prefix, "ipv6Prefix");
                }
                Add(cidr, "Google Cloud", HostingKind.Cloud, string.Empty, Text(prefix, "scope"));
            }
        }
        Require("Google Cloud", 100);

        // AzureCloud.<region> tags name the region; the global AzureCloud tag covers prefixes no regional tag lists.
        AzureServiceTagCatalog azure = AzureServiceTagCatalog.Parse(sources.Azure, sources.AzureUrl);
        foreach (AzureServiceTagEntry tag in azure.Entries.OrderBy(static t => t.Name, StringComparer.Ordinal)) {
            bool cloud = string.Equals(tag.Name, "AzureCloud", StringComparison.OrdinalIgnoreCase) || tag.Name.StartsWith("AzureCloud.", StringComparison.OrdinalIgnoreCase);
            bool frontDoor = string.Equals(tag.Name, "AzureFrontDoor.Frontend", StringComparison.OrdinalIgnoreCase);
            if (!cloud && !frontDoor) {
                continue;
            }
            foreach (IpCidrRange prefix in tag.AddressPrefixes) {
                Add(prefix.ToString(), "Microsoft Azure", frontDoor ? HostingKind.Cdn : HostingKind.Cloud, frontDoor ? "FrontDoor" : string.Empty, tag.Region);
            }
        }
        Require("Microsoft Azure", 1000);

        using (JsonDocument oracle = JsonDocument.Parse(sources.Oracle)) {
            foreach (JsonElement region in oracle.RootElement.GetProperty("regions").EnumerateArray()) {
                string name = Text(region, "region");
                foreach (JsonElement cidr in region.GetProperty("cidrs").EnumerateArray()) {
                    Add(Text(cidr, "cidr"), "Oracle Cloud", HostingKind.Cloud, string.Empty, name);
                }
            }
        }
        Require("Oracle Cloud", 100);

        foreach (string cidr in Cidrs(sources.Cloudflare)) {
            Add(cidr, "Cloudflare", HostingKind.Cdn, string.Empty, string.Empty);
        }
        Require("Cloudflare", 10);

        using (JsonDocument fastly = JsonDocument.Parse(sources.Fastly)) {
            foreach (string array in new[] { "addresses", "ipv6_addresses" }) {
                if (!fastly.RootElement.TryGetProperty(array, out JsonElement items)) {
                    continue;
                }
                foreach (JsonElement item in items.EnumerateArray()) {
                    Add(item.GetString() ?? string.Empty, "Fastly", HostingKind.Cdn, string.Empty, string.Empty);
                }
            }
        }
        Require("Fastly", 10);

        foreach (string cidr in Cidrs(sources.Akamai)) {
            Add(cidr, "Akamai", HostingKind.Cdn, string.Empty, string.Empty);
        }
        Require("Akamai", 3);

        // DigitalOcean and Linode publish RFC 8805 geofeeds: prefix, country, region, city, postal code.
        foreach (var (prefix, city) in Geofeed(sources.DigitalOcean)) {
            Add(prefix, "DigitalOcean", HostingKind.Cloud, string.Empty, city);
        }
        Require("DigitalOcean", 100);
        foreach (var (prefix, city) in Geofeed(sources.Linode)) {
            Add(prefix, "Linode (Akamai Cloud)", HostingKind.Cloud, string.Empty, city);
        }
        Require("Linode (Akamai Cloud)", 50);

        foreach (var (asn, provider, kind) in AutonomousSystems) {
            lines.Add(string.Join("\t", "as" + asn.ToString(CultureInfo.InvariantCulture), provider, kind.ToString(), string.Empty, string.Empty));
        }

        counts = perProvider;
        var text = new StringBuilder();
        text.Append("# Published hosting and CDN ranges. Generated by Scripts/Update-HostingRanges.ps1 on ")
            .Append(generated.UtcDateTime.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture)).Append(".\n");
        text.Append("# Azure service tags change number ").Append(azure.ChangeNumber).Append(".\n");
        text.Append("# Sources: ").Append(string.Join(" ", Aws, GoogleCloud, AzureServiceTagsPage, Oracle, CloudflareV4, CloudflareV6, Fastly, AkamaiV4, AkamaiV6, DigitalOcean, Linode)).Append('\n');
        foreach (string line in lines) {
            text.Append(line).Append('\n');
        }
        return text.ToString();
    }

    private static async Task<string> GetAsync(HttpClient client, string url, CancellationToken cancellationToken) {
        using HttpResponseMessage response = await client.GetAsync(url, cancellationToken).ConfigureAwait(false);
        if (!response.IsSuccessStatusCode) {
            throw new HttpRequestException($"Downloading {url} failed with {(int)response.StatusCode} {response.ReasonPhrase}.");
        }
        byte[] body = await response.Content.ReadAsByteArrayAsync().ConfigureAwait(false);
        return Encoding.UTF8.GetString(body);
    }

    // Plain prefix lists are fetched per address family; each one must hold prefixes of that family, so an error
    // page served for one of them fails the update instead of silently dropping that family.
    private static async Task<string> GetPrefixListAsync(HttpClient client, string url, bool ipv6, CancellationToken cancellationToken) {
        string text = await GetAsync(client, url, cancellationToken).ConfigureAwait(false);
        return RequirePrefixList(text, url, ipv6);
    }

    internal static string RequirePrefixList(string text, string url, bool ipv6) {
        if (!Cidrs(text).Any(cidr => (cidr.IndexOf(':') >= 0) == ipv6)) {
            throw new InvalidDataException($"{url} did not return a list of IPv{(ipv6 ? 6 : 4)} prefixes.");
        }
        return text;
    }

    private static IEnumerable<string> Cidrs(string text) =>
        text.Split('\n').Select(static l => l.Trim()).Where(static l => l.Length > 0 && l[0] != '#' && l.IndexOf('/') > 0 && IpCidrRange.TryParse(l, out _));

    private static IEnumerable<(string Prefix, string City)> Geofeed(string text) {
        var fields = new List<string>(6);
        foreach (string raw in text.Split('\n')) {
            string line = raw.Trim();
            if (!Csv.Split(line, fields) || fields.Count < 1) {
                continue;
            }
            yield return (fields[0].Trim(), fields.Count > 3 ? fields[3].Trim() : string.Empty);
        }
    }

    private static string Text(JsonElement element, string property) =>
        element.TryGetProperty(property, out JsonElement value) && value.ValueKind == JsonValueKind.String ? value.GetString() ?? string.Empty : string.Empty;

    private static string Clean(string value) => (value ?? string.Empty).Replace('\t', ' ').Replace('\n', ' ').Trim();
}
