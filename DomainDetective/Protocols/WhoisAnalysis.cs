using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net.Sockets;
using System.Net;
using System.Net.Http;
using System.Text;
using System.Text.RegularExpressions;
using System.Globalization;
using System.Text.Json;
using DomainDetective.Helpers;
using DnsClientX;
using System.Threading;
using System.Threading.Tasks;

namespace DomainDetective;

/// <summary>
/// Queries WHOIS servers and parses registration details.
/// </summary>
/// <para>Part of the DomainDetective project.</para>
public partial class WhoisAnalysis : IHasAssessments {
    /// <summary>DNS configuration used for auxiliary lookups (e.g., whois-servers.net).</summary>
    public DnsConfiguration DnsConfiguration { get; set; } = new DnsConfiguration();
    private string TLD { get; set; } = string.Empty;
    private string _domainName = string.Empty;

    /// <summary>The domain name being queried.</summary>
    public string DomainName {
        get => _domainName;
        set {
            try {
                _domainName = DomainHelper.ValidateIdn(value);
            } catch (ArgumentException) {
                _domainName = value;
            }
        }
    }
    /// <summary>Top-level domain portion of <see cref="DomainName"/>.</summary>
    public string Tld => TLD;

    /// <summary>WHOIS registrar name.</summary>
    public string? Registrar { get; set; }

    /// <summary>Creation date string as returned by the server.</summary>
    public string? CreationDate { get; set; }

    /// <summary>Expiry date string as returned by the server.</summary>
    public string? ExpiryDate { get; set; }

    /// <summary>Last updated date string.</summary>
    public string? LastUpdated { get; set; }

    /// <summary>Entity the domain is registered to.</summary>
    public string? RegisteredTo { get; set; }

    /// <summary>Name servers listed in the response.</summary>
    public List<string> NameServers { get; set; } = new List<string>();

    /// <summary>Timeout applied when querying WHOIS servers.</summary>
    public TimeSpan Timeout { get; set; } = TimeSpan.FromSeconds(30);

    /// <summary>Type of registrant if provided.</summary>
    public string? RegistrantType { get; set; }

    /// <summary>Registrant country code.</summary>
    public string? Country { get; set; }

    /// <summary>DNSSEC status string.</summary>
    public string? DnsSec { get; set; }

    /// <summary>Raw DNS record returned, if any.</summary>
    public string? DnsRecord { get; set; }

    /// <summary>Registrar address text.</summary>
    public string? RegistrarAddress { get; set; }

    /// <summary>Registrar phone number.</summary>
    public string? RegistrarTel { get; set; }

    /// <summary>Registrar website URL.</summary>
    public string? RegistrarWebsite { get; set; }

    /// <summary>Registrar licence identifier.</summary>
    public string? RegistrarLicense { get; set; }
    /// <summary>Gets or sets the registrar email value.</summary>
    public string? RegistrarEmail { get; set; }
    /// <summary>Gets or sets the registrar abuse email value.</summary>
    public string? RegistrarAbuseEmail { get; set; }
    /// <summary>Gets or sets the registrar abuse phone value.</summary>
    public string? RegistrarAbusePhone { get; set; }
    /// <summary>Gets or sets the whois data value.</summary>
    public string WhoisData { get; set; } = string.Empty;
    /// <summary>When true, follows Registrar WHOIS referrals for gTLDs when available.</summary>
    public bool FollowReferral { get; set; } = false;
    /// <summary>Maximum referral depth when <see cref="FollowReferral"/> is enabled.</summary>
    public int MaxReferralDepth { get; set; } = 2;
    /// <summary>WHOIS servers visited via referral (in order).</summary>
    public List<string> ReferralChain { get; private set; } = new List<string>();
    /// <summary>Gets or sets the expires soon value.</summary>
    public bool ExpiresSoon { get; private set; }
    /// <summary>Gets or sets the is expired value.</summary>
    public bool IsExpired { get; private set; }
    /// <summary>Gets or sets the days until expiration value.</summary>
    public int? DaysUntilExpiration { get; private set; }
    /// <summary>Gets or sets the registrar locked value.</summary>
    public bool RegistrarLocked { get; private set; }
    /// <summary>Gets or sets the privacy protected value.</summary>
    public bool PrivacyProtected { get; private set; }
    /// <summary>Gets or sets the expiration warning threshold value.</summary>
    public TimeSpan ExpirationWarningThreshold { get; set; } = TimeSpan.FromDays(30);
    /// <summary>Gets or sets the expiration long term threshold value.</summary>
    public TimeSpan ExpirationLongTermThreshold { get; set; } = TimeSpan.FromDays(365);
    /// <summary>Gets or sets the snapshot directory value.</summary>
    public string? SnapshotDirectory { get; set; }
    /// <summary>Gets or sets the registrar id value.</summary>
    public string? RegistrarId { get; private set; }
    /// <summary>Represents the iana query override value.</summary>
    public Func<string, Task<string>>? IanaQueryOverride { private get; set; }
    /// <summary>Gets the assessments value.</summary>
    public List<Assessment> Assessments { get; } = new();

    /// <summary>Maximum number of WHOIS TCP connect/query retries on transient failures.</summary>
    public int MaxQueryRetries { get; set; } = 3;
    /// <summary>Base delay used for exponential backoff between retries.</summary>
    public TimeSpan RetryBackoffBase { get; set; } = TimeSpan.FromMilliseconds(200);
    /// <summary>Maximum additional random jitter (in milliseconds) added to backoff.</summary>
    public int RetryJitterMaxMs { get; set; } = 100;

    /// <summary>The WHOIS server used to fulfill the query.</summary>
    public string? WhoisServerUsed { get; private set; }
    /// <summary>How the WHOIS server was determined (StaticMap, whois-servers.net, IANA).</summary>
    public string? WhoisLookupSource { get; private set; }

    private static readonly InternalLogger _logger = new();
    private static readonly string[] _licensePrefixes = {
        "Registrar License:",
        "Registrar Licence:",
        "Registrar License Number:",
        "Registrar Licence Number:"
    };

    private static readonly string[] _privacyIndicators = {
        "redacted for privacy",
        "contact privacy",
        "whois privacy",
        "privacy service",
        "domains by proxy",
        "whoisguard",
        "withheld for privacy",
        "privacyguardian.org",
        "privacy protection"
    };

    private static readonly Regex _expiryDateRegex = new(
        "^\\s*(Registry Expiry Date:|Expiry date:|expire:|renewal date:)\\s*(.*)$",
        RegexOptions.IgnoreCase);

    private static readonly Regex _whoisServerRegex = new(
        "whois:[ \\t]*([A-Za-z0-9:._-]+)",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.Compiled);
    // IANA leaves the field empty for a registry without a server, and finds no object for an unknown top-level domain.
    private static readonly Regex _noWhoisServerRegex = new(
        "whois:[ \\t]*\\r?$|returned 0 objects",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.Multiline | RegexOptions.Compiled);
    private static readonly Regex _replyDomainRegex = new(
        "^[ \\t]*domain(?: name)?:[ \\t]*(\\S+)",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.Multiline | RegexOptions.Compiled);
    private static readonly Regex _referralServerRegex1 = new(
        "Registrar\\s+WHOIS\\s+Server:\\s*([A-Za-z0-9:._-]+)",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.Compiled);
    private static readonly Regex _referralServerRegex2 = new(
        "Whois\\s+Server:\\s*([A-Za-z0-9:._-]+)",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.Compiled);
    private static readonly Regex _referralServerRegex3 = new(
        "ReferralServer:\\s*whois://([A-Za-z0-9:._-]+)",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.Compiled);

    private void SetExpiryDate(string value) {
        if (RegistryDate.TryParse(value, out var expiry)) {
            ExpiryDate = expiry.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", CultureInfo.InvariantCulture);
        } else if (!RegistryDate.TryParse(ExpiryDate ?? string.Empty, out _)) {
            // Text such as "REDACTED" from a registrar does not replace the registry's date.
            ExpiryDate = value.Trim();
        }
    }

    private void NormalizeExpiryDateInData() {
        if (string.IsNullOrEmpty(ExpiryDate) || string.IsNullOrEmpty(WhoisData)) {
            return;
        }
        var lines = WhoisData.Split('\n');
        for (var i = 0; i < lines.Length; i++) {
            var match = _expiryDateRegex.Match(lines[i]);
            if (match.Success) {
                lines[i] = $"{match.Groups[1].Value} {ExpiryDate}";
            }
        }
        WhoisData = string.Join("\n", lines);
    }

    private void ParseRegistrarLicense(string trimmedLine) {
        foreach (var prefix in _licensePrefixes) {
            if (trimmedLine.StartsWith(prefix, StringComparison.OrdinalIgnoreCase)) {
                RegistrarLicense = trimmedLine.Substring(prefix.Length).Trim();
                break;
            }
        }
    }

    // Lock object used to synchronize access to the WhoisServers dictionary
    // since Dictionary<TK,TV> is not thread safe for concurrent writes.
    private readonly object _whoisServersLock = new();

    // Lock object used to synchronize access to the IpWhoisServers list.
    private readonly object _ipWhoisServersLock = new();

    // List of WHOIS servers queried for IP information. Modify this collection
    // only while holding _ipWhoisServersLock to avoid race conditions.
    private readonly List<string> IpWhoisServers = new() {
        "whois.arin.net",
        "whois.ripe.net",
        "whois.apnic.net"
    };

    // Mapping of TLDs to WHOIS servers. Modify this collection only while
    // holding _whoisServersLock to avoid race conditions in multi-threaded tests
    // or applications.
    private static readonly System.Collections.Concurrent.ConcurrentDictionary<string, string> GlobalWhoisServersCache = new(System.StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, string> WhoisServers =
        new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase) {
        {"ac", "whois.nic.ac"},
        {"ad", "whois.nic.ad"},
        {"ae", "whois.aeda.net.ae"},
        {"aero", "whois.aero"},
        {"af", "whois.nic.af"},
        {"ag", "whois.nic.ag"},
        {"ai", "whois.nic.ai"},
        {"am", "whois.amnic.net"},
        {"as", "whois.nic.as"},
        {"asia", "whois.nic.asia"},
        {"at", "whois.nic.at"},
        {"au", "whois.auda.org.au"},
        {"aw", "whois.nic.aw"},
        {"ax", "whois.ax"},
        {"bar", "whois.nic.bar"},
        {"be", "whois.dns.be"},
        {"berlin", "whois.nic.berlin"},
        {"best", "whois.nic.best"},
        {"bg", "whois.register.bg"},
        {"bi", "whois1.nic.bi"},
        {"biz", "whois.nic.biz"},
        {"bj", "whois.nic.bj"},
        {"bo", "whois.nic.bo"},
        {"br", "whois.registro.br"},
        {"br.com", "whois.centralnic.com"},
        {"bw", "whois.nic.net.bw"},
        {"by", "whois.cctld.by"},
        {"bz", "whois.belizenic.bz"},
        {"bzh", "whois.nic.bzh"},
        {"ca", "whois.cira.ca"},
        {"cat", "whois.nic.cat"},
        {"cc", "ccwhois.verisign-grs.com"},
        {"cd", "whois.nic.cd"},
        {"ceo", "whois.nic.ceo"},
        {"cf", "whois.dot.cf"},
        {"ch", "whois.nic.ch"},
        {"ci", "whois.nic.ci"},
        {"ck", "whois.nic.ck"},
        {"cl", "whois.nic.cl"},
        {"cloud", "whois.nic.cloud"},
        {"club", "whois.nic.club"},
        {"cn", "whois.cnnic.cn"},
        {"cn.com", "whois.centralnic.com"},
        {"co", "whois.registry.co"},
        {"co.nl", "whois.co.nl"},
        {"com", "whois.verisign-grs.com"},
        {"coop", "whois.nic.coop"},
        {"cx", "whois.nic.cx"},
        {"cz", "whois.nic.cz"},
        {"de", "whois.denic.de"},
        {"dk", "whois.punktum.dk"},
        {"dm", "whois.dmdomains.dm"},
        {"dz", "whois.nic.dz"},
        {"ec", "whois.nic.ec"},
        {"edu", "whois.educause.edu"},
        {"ee", "whois.tld.ee"},
        {"es", "whois.nic.es"},
        {"eu", "whois.eu"},
        {"eu.com", "whois.centralnic.com"},
        {"eus", "whois.nic.eus"},
        {"fi", "whois.fi"},
        {"fo", "whois.nic.fo"},
        {"fr", "whois.nic.fr"},
        {"gb.com", "whois.centralnic.com"},
        {"gb.net", "whois.centralnic.com"},
        {"qc.com", "whois.centralnic.com"},
        {"ge", "whois.nic.ge"},
        {"gg", "whois.gg"},
        {"gi", "whois.identitydigital.services"},
        {"gl", "whois.nic.gl"},
        {"gov", "whois.nic.gov"},
        {"gs", "whois.nic.gs"},
        {"gy", "whois.registry.gy"},
        {"hamburg", "whois.nic.hamburg"},
        {"hiphop", "whois.nic.hiphop"},
        {"hk", "whois.hkirc.hk"},
        {"hm", "whois.registry.hm"},
        {"hn", "whois.nic.hn"},
        {"host", "whois.nic.host"},
        {"hr", "whois.dns.hr"},
        {"ht", "whois.nic.ht"},
        {"hu", "whois.nic.hu"},
        {"hu.com", "whois.centralnic.com"},
        {"id", "whois.id"},
        {"ie", "whois.weare.ie"},
        {"il", "whois.isoc.org.il"},
        {"im", "whois.nic.im"},
        {"in", "whois.nixiregistry.in"},
        {"ink", "whois.nic.ink"},
        {"int", "whois.iana.org"},
        {"io", "whois.nic.io"},
        {"iq", "whois.cmc.iq"},
        {"ir", "whois.nic.ir"},
        {"is", "whois.isnic.is"},
        {"it", "whois.nic.it"},
        {"je", "whois.je"},
        {"jp", "whois.jprs.jp"},
        {"ke", "whois.kenic.or.ke"},
        {"kg", "whois.kg"},
        {"ki", "whois.nic.ki"},
        {"kr", "whois.kr"},
        {"kz", "whois.nic.kz"},
        {"la", "whois.nic.la"},
        {"li", "whois.nic.li"},
        {"london", "whois.nic.london"},
        {"lt", "whois.domreg.lt"},
        {"lu", "whois.dns.lu"},
        {"lv", "whois.nic.lv"},
        {"ly", "whois.nic.ly"},
        {"ma", "whois.registre.ma"},
        {"mc", "whois.nic.mc"},
        {"md", "whois.nic.md"},
        {"me", "whois.nic.me"},
        {"mg", "whois.nic.mg"},
        {"mk", "whois.marnet.mk"},
        {"ml", "whois.nic.ml"},
        {"mo", "whois.monic.mo"},
        {"mobi", "whois.nic.mobi"},
        {"ms", "whois.nic.ms"},
        {"mu", "whois.tld.mu"},
        {"museum", "whois.nic.museum"},
        {"mx", "whois.mx"},
        {"my", "whois.mynic.my"},
        {"mz", "whois.nic.mz"},
        {"name", "whois.nic.name"},
        {"nc", "whois.nc"},
        {"net", "whois.verisign-grs.com"},
        {"nf", "whois.nic.nf"},
        {"ng", "whois.nic.net.ng"},
        {"nl", "whois.domain-registry.nl"},
        {"no", "whois.norid.no"},
        {"no.com", "whois.centralnic.com"},
        {"nu", "whois.iis.nu"},
        {"nz", "whois.irs.net.nz"},
        {"om", "whois.registry.om"},
        {"ong", "whois.nic.ong"},
        {"ooo", "whois.nic.ooo"},
        {"org", "whois.publicinterestregistry.org"},
        {"paris", "whois.nic.paris"},
        {"pe", "kero.yachay.pe"},
        {"pf", "whois.registry.pf"},
        {"pics", "whois.nic.pics"},
        {"pl", "whois.dns.pl"},
        {"pm", "whois.nic.pm"},
        {"pr", "whois.identitydigital.services"},
        {"press", "whois.nic.press"},
        {"pt", "whois.dns.pt"},
        {"pw", "whois.nic.pw"},
        {"qa", "whois.registry.qa"},
        {"re", "whois.nic.re"},
        {"ro", "whois.rotld.ro"},
        {"rs", "whois.rnids.rs"},
        {"ru", "whois.tcinet.ru"},
        {"sa", "whois.nic.net.sa"},
        {"sa.com", "whois.centralnic.com"},
        {"sb", "whois.nic.net.sb"},
        {"sc", "whois.nic.sc"},
        {"se", "whois.iis.se"},
        {"se.com", "whois.centralnic.com"},
        {"se.net", "whois.centralnic.com"},
        {"sg", "whois.sgnic.sg"},
        {"sh", "whois.nic.sh"},
        {"si", "whois.register.si"},
        {"sk", "whois.sk-nic.sk"},
        {"sm", "whois.nic.sm"},
        {"st", "whois.nic.st"},
        {"so", "whois.nic.so"},
        {"su", "whois.tcinet.ru"},
        {"sx", "whois.sx"},
        {"sy", "whois.tld.sy"},
        {"tc", "whois.nic.tc"},
        {"tel", "whois.nic.tel"},
        {"tf", "whois.nic.tf"},
        {"th", "whois.thnic.co.th"},
        {"tk", "whois.dot.tk"},
        {"tl", "whois.nic.tl"},
        {"tm", "whois.nic.tm"},
        {"tn", "whois.ati.tn"},
        {"to", "whois.tonicregistry.to"},
        {"top", "whois.nic.top"},
        {"tr", "whois.trabis.gov.tr"},
        {"tw", "whois.twnic.net.tw"},
        {"tv", "whois.nic.tv"},
        {"tz", "whois.tznic.or.tz"},
        {"ua", "whois.ua"},
        {"ug", "whois.co.ug"},
        {"uk", "whois.nic.uk"},
        {"uk.com", "whois.centralnic.com"},
        {"uk.net","whois.centralnic.com"},
        {"ac.uk","whois.ja.net"},
        {"gov.uk","whois.ja.net"},
        {"us","whois.nic.us"},
        {"us.com","whois.centralnic.com"},
        {"uy","whois.nic.org.uy"},
        {"uy.com","whois.centralnic.com"},
        {"uz","whois.cctld.uz"},
        {"vc","whois.identitydigital.services"},
        {"ve","whois.nic.ve"},
        {"vg","whois.nic.vg"},
        {"vu","whois.dnrs.vu"},
        {"wang","whois.gtld.zdns.cn"},
        {"wf","whois.nic.wf"},
        {"wiki","whois.nic.wiki"},
        {"ws","whois.website.ws"},
        {"xxx","whois.nic.xxx"},
        {"xyz","whois.nic.xyz"},
        {"za.com","whois.centralnic.com"}
    };

    /// <summary>Initializes a new instance of the WhoisAnalysis class.</summary>
    public WhoisAnalysis() { }

    private async Task<string?> GetWhoisServer(string domain, CancellationToken cancellationToken) {
        string[] domainParts = domain.Split('.');
        if (domainParts.Length > 2) {
            string compoundTld = string.Join(".", domainParts.Skip(domainParts.Length - 2));
            lock (_whoisServersLock) {
                if (WhoisServers.TryGetValue(compoundTld, out var server) && !string.IsNullOrWhiteSpace(server)) {
                    TLD = compoundTld;
                    _logger?.WriteVerbose("WHOIS TLD '{0}' uses server '{1}'", TLD, server);
                    WhoisServerUsed = server;
                    WhoisLookupSource = "StaticMap";
                    return server;
                }
                if (GlobalWhoisServersCache.TryGetValue(compoundTld, out var cached)) {
                    WhoisServers[compoundTld] = cached;
                    TLD = compoundTld;
                    WhoisLookupSource = "Cache";
                    WhoisServerUsed = cached;
                    return cached;
                }
            }
        }

        string singleTld = domainParts[domainParts.Length - 1];
        TLD = singleTld;
        lock (_whoisServersLock) {
            if (WhoisServers.TryGetValue(singleTld, out var server) && !string.IsNullOrWhiteSpace(server)) {
                _logger?.WriteVerbose("WHOIS TLD '{0}' uses server '{1}'", TLD, server);
                WhoisServerUsed = server;
                WhoisLookupSource = "StaticMap";
                return server;
            }
            if (GlobalWhoisServersCache.TryGetValue(singleTld, out var cached2)) {
                WhoisServers[singleTld] = cached2;
                WhoisServerUsed = cached2;
                WhoisLookupSource = "Cache";
                return cached2;
            }
        }

        string? dynamicServer = await LookupWhoisServerAsync(singleTld, cancellationToken).ConfigureAwait(false);
        if (dynamicServer != null) {
            lock (_whoisServersLock) {
                WhoisServers[singleTld] = dynamicServer;
            }
            WhoisServerUsed = dynamicServer;
            GlobalWhoisServersCache[singleTld] = dynamicServer;
            }

        return dynamicServer;
    }

    // Set when IANA answered that the registry runs no WHOIS server, as opposed to nobody answering.
    private bool _registryHasNoServer;

    internal Func<string, Task<bool>>? SystemLookupOverride { get; set; }

    private static async Task<bool> SystemResolvesAsync(string host) {
        try {
            return (await Dns.GetHostAddressesAsync(host).ConfigureAwait(false)).Length > 0;
        } catch (SocketException) {
            return false;
        }
    }

    private async Task<string?> LookupWhoisServerAsync(string tld, CancellationToken cancellationToken) {
        // IANA knows the current server of every top-level domain, and which ones have none.
        string? response = null;
        if (IanaQueryOverride != null) {
            response = await IanaQueryOverride(tld).ConfigureAwait(false);
        } else {
            // Leaves time for the other lookup when IANA is slow.
            using var ianaLimit = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            if (Timeout > TimeSpan.Zero) ianaLimit.CancelAfter(TimeSpan.FromTicks(Timeout.Ticks / 2));
            try {
                using var httpResponse = await SharedHttpClient.Instance.GetAsync($"https://www.iana.org/whois?q={tld}", ianaLimit.Token).ConfigureAwait(false);
                if (httpResponse.IsSuccessStatusCode) {
                    response = await httpResponse.Content.ReadAsStringAsync().ConfigureAwait(false);
                }
            } catch (Exception ex) when (ex is HttpRequestException or OperationCanceledException && !cancellationToken.IsCancellationRequested) {
                _logger?.WriteVerbose("IANA did not answer for TLD '{0}': {1}", tld, ex.Message);
            }
        }

        if (response != null) {
            Match match = _whoisServerRegex.Match(response);
            if (match.Success) {
                var server = match.Groups[1].Value;
                _logger?.WriteVerbose("WHOIS server discovered via IANA: {0}", server);
                WhoisLookupSource = "IANA";
                return server;
            }
            if (_noWhoisServerRegex.IsMatch(response)) {
                _logger?.WriteVerbose("IANA lists no WHOIS server for TLD '{0}'", tld);
                _registryHasNoServer = true;
                return null;
            }
            _logger?.WriteVerbose("IANA sent an unexpected answer for TLD '{0}'", tld);
        }

        var host = $"{tld}.whois-servers.net";
        try {
            var answers = await DnsConfiguration.QueryDNS(host, DnsRecordType.A, cancellationToken: cancellationToken).ConfigureAwait(false);
            if (answers != null && answers.Length > 0) {
                _logger?.WriteVerbose("WHOIS server autodetected via DNS: {0}", host);
                WhoisLookupSource = "whois-servers.net";
                return host;
            }
        } catch (Exception ex) when (!cancellationToken.IsCancellationRequested) {
            _logger?.WriteVerbose("WHOIS server lookup failed for {0}: {1}", host, ex.Message);
            // The connection itself uses the system resolver, which may work where the chosen DNS server does not.
            if (await (SystemLookupOverride ?? SystemResolvesAsync)(host).WaitWithCancellation(cancellationToken).ConfigureAwait(false)) {
                WhoisLookupSource = "whois-servers.net";
                return host;
            }
        }
        return null;
    }

    /// <summary>
    /// Queries a single WHOIS server for the specified domain.
    /// </summary>
    public async Task QueryWhoisServer(string domain, CancellationToken cancellationToken = default) {
        if (string.IsNullOrWhiteSpace(domain) || !domain.Contains('.')) {
            throw new UnsupportedTldException(domain, domain);
        }
        AssessmentCollector.StartRun(this, cancellationToken);
        DomainName = domain;
        ResetReply();
        using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeoutCts.CancelAfter(Timeout);
        string? whoisServer = null;
        try {
            whoisServer = await GetWhoisServer(domain, timeoutCts.Token).ConfigureAwait(false);
            if (whoisServer == null) {
                if (_registryHasNoServer) throw new UnsupportedTldException(domain, TLD);
                throw new IOException($"neither IANA nor whois-servers.net said which server serves .{TLD}");
            }
            var serverParts = whoisServer.Split(':');
            var host = serverParts[0];
            var port = 43;
            if (serverParts.Length > 1 && int.TryParse(serverParts[1], out var customPort)) {
                port = customPort;
            }

            byte[] responseBytes = Array.Empty<byte>();
            Exception? lastEx = null;
            var retries = Math.Max(1, MaxQueryRetries);
            for (int attempt = 0; attempt < retries; attempt++) {
                try {
                    using TcpClient tcpClient = new TcpClient();
                    await tcpClient.ConnectAsync(host, port).WaitWithCancellation(timeoutCts.Token);
                    _logger?.WriteVerbose("Connected to WHOIS server {0}:{1} (attempt {2})", host, port, attempt + 1);

                    using NetworkStream networkStream = tcpClient.GetStream();
                    using (var streamWriter = new StreamWriter(networkStream, Encoding.ASCII, 1024, leaveOpen: true) { NewLine = "\r\n" }) {
                        await streamWriter.WriteLineAsync(domain).WaitWithCancellation(timeoutCts.Token);
                        await streamWriter.FlushAsync().WaitWithCancellation(timeoutCts.Token);
                    }

                    await networkStream.FlushAsync().WaitWithCancellation(timeoutCts.Token);
                    responseBytes = await ReadReplyAsync(networkStream, timeoutCts.Token);
                    lastEx = null;
                    break;
                } catch (IOException ex) {
                    lastEx = ex;
                } catch (SocketException ex) {
                    lastEx = ex;
                }
                // Exponential backoff with jitter
                var baseMs = (int)System.Math.Max(0, RetryBackoffBase.TotalMilliseconds);
                var jitter = new System.Random().Next(0, System.Math.Max(0, RetryJitterMaxMs));
                var delayMs = baseMs * (int)System.Math.Pow(2, attempt) + jitter;
                await Task.Delay(delayMs, timeoutCts.Token);
            }
            if (responseBytes.Length == 0 && lastEx != null) throw lastEx;

            string response = Encoding.UTF8.GetString(responseBytes);
            if (response.Contains('\uFFFD')) {
                response = Encoding.GetEncoding("ISO-8859-1").GetString(responseBytes);
            }

            response = Regex.Replace(
                response,
                "\r\n|\n|\r",
                "\n",
                RegexOptions.CultureInvariant | RegexOptions.Multiline);
            WhoisData = response;
            using (var _collector = AssessmentCollector.ForAnalysis(_logger!, this, category: "WHOIS", target: domain))
            {
                ParseWhoisData();
            }
            NormalizeExpiryDateInData();
            _logger?.WriteVerbose("WHOIS received {0} bytes; Registrar='{1}', Expiry='{2}'", responseBytes.Length, Registrar, ExpiryDate);

            // Follow registrar referrals when enabled
            if (FollowReferral && MaxReferralDepth > 0)
            {
                await FollowRegistrarReferralAsync(domain, response, whoisServer, timeoutCts.Token, cancellationToken).ConfigureAwait(false);
            }
        } catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested) {
            throw;
        } catch (Exception ex) when (ex is not UnsupportedTldException) {
            using var collector = AssessmentCollector.ForAnalysis(_logger, this, category: "WHOIS", target: domain);
            _logger.WriteErrorCode(
                WhoisCodes.QueryFailed,
                "Error querying WHOIS server {0} for domain {1}: {2}",
                whoisServer ?? "(not found)",
                domain,
                ex.Message);
        }
    }

    /// <summary>Forgets the reply for an earlier domain, which would otherwise stay when the next query fails.</summary>
    private void ResetReply()
    {
        WhoisData = string.Empty;
        Registrar = CreationDate = ExpiryDate = LastUpdated = RegisteredTo = RegistrantType = Country = null;
        DnsSec = DnsRecord = RegistrarAddress = RegistrarTel = RegistrarWebsite = RegistrarLicense = RegistrarEmail = null;
        RegistrarAbuseEmail = RegistrarAbusePhone = RegistrarId = WhoisServerUsed = WhoisLookupSource = null;
        NameServers = new List<string>();
        ReferralChain = new List<string>();
        _registryHasNoServer = false;
        ExpiresSoon = IsExpired = RegistrarLocked = PrivacyProtected = false;
        DaysUntilExpiration = null;
    }

    private string? ExtractReferralServer(string response)
    {
        var m1 = _referralServerRegex1.Match(response);
        if (m1.Success) return m1.Groups[1].Value.Trim();
        var m2 = _referralServerRegex2.Match(response);
        if (m2.Success) return m2.Groups[1].Value.Trim();
        var m3 = _referralServerRegex3.Match(response);
        if (m3.Success) return m3.Groups[1].Value.Trim();
        return null;
    }

    private async Task FollowRegistrarReferralAsync(string domain, string initialResponse, string initialServer, CancellationToken ct, CancellationToken callerCancellationToken)
    {
        string? current = ExtractReferralServer(initialResponse);
        int depth = 0;
        while (!string.IsNullOrWhiteSpace(current) && depth < MaxReferralDepth)
        {
            depth++;
            ReferralChain.Add(current!);
            _logger?.WriteVerbose("Following referral to WHOIS server: {0}", current);
            string? nextResponse = await QueryWhoisRawAsyncInternal(current!, domain, ct, callerCancellationToken).ConfigureAwait(false);
            if (nextResponse == null || string.IsNullOrWhiteSpace(nextResponse)) break;
            string replyDomain = _replyDomainRegex.Match(nextResponse).Groups[1].Value.TrimEnd('.');
            if (!replyDomain.Equals(domain.TrimEnd('.'), StringComparison.OrdinalIgnoreCase)
                && !replyDomain.Equals(DomainName?.TrimEnd('.'), StringComparison.OrdinalIgnoreCase))
            {
                _logger?.WriteVerbose("WHOIS server {0} did not answer for {1}; keeping the earlier reply", current, domain);
                break;
            }

            // Overwrite data with registrar WHOIS details
            WhoisServerUsed = current;
            WhoisLookupSource = "Referral";
            WhoisData = nextResponse;
            // The registrar's date replaces the registry's, and so does what it means.
            Assessments.RemoveAll(static a => a.Code is WhoisCodes.ExpirySoon or WhoisCodes.Expired or WhoisCodes.ExpiryFuture);
            using (var _collector = AssessmentCollector.ForAnalysis(_logger!, this, category: "WHOIS", target: domain))
            {
                ParseWhoisData();
            }
            NormalizeExpiryDateInData();

            // Check if further referrals exist
            current = ExtractReferralServer(nextResponse);
        }
    }

    private Task<string?> QueryWhoisRawAsync(string server, string domain, CancellationToken ct)
    {
        return QueryWhoisRawAsyncInternal(server, domain, ct, ct);
    }

    private const int MaxReplyBytes = 1024 * 1024;

    private static async Task<byte[]> ReadReplyAsync(Stream stream, CancellationToken cancellationToken)
    {
        using var reply = new MemoryStream();
        var buffer = new byte[16 * 1024];
        int read;
        while ((read = await stream.ReadAsync(buffer, 0, buffer.Length, cancellationToken).ConfigureAwait(false)) > 0)
        {
            if (reply.Length + read > MaxReplyBytes)
            {
                // Not an IOException, which would ask the same server again.
                throw new InvalidDataException($"The WHOIS reply is larger than {MaxReplyBytes} bytes.");
            }
            reply.Write(buffer, 0, read);
        }
        return reply.ToArray();
    }

    private async Task<string?> QueryWhoisRawAsyncInternal(string server, string domain, CancellationToken ct, CancellationToken callerCancellationToken = default)
    {
        try
        {
            var serverParts = server.Split(':');
            var host = serverParts[0];
            var port = 43;
            if (serverParts.Length > 1 && int.TryParse(serverParts[1], out var customPort)) port = customPort;

            byte[] responseBytes = Array.Empty<byte>();
            Exception? lastEx = null;
            var retries = Math.Max(1, MaxQueryRetries);
            for (int attempt = 0; attempt < retries; attempt++)
            {
                try
                {
                    using var tcpClient = new TcpClient();
#if NET8_0_OR_GREATER
                    await tcpClient.ConnectAsync(host, port, ct).ConfigureAwait(false);
#else
                    await tcpClient.ConnectAsync(host, port).WaitWithCancellation(ct).ConfigureAwait(false);
#endif
                    using var networkStream = tcpClient.GetStream();
                    using (var writer = new StreamWriter(networkStream, Encoding.ASCII, 1024, leaveOpen: true) { NewLine = "\r\n" })
                    {
                        await writer.WriteLineAsync(domain).WaitWithCancellation(ct).ConfigureAwait(false);
                        await writer.FlushAsync().WaitWithCancellation(ct).ConfigureAwait(false);
                    }
                    await networkStream.FlushAsync().WaitWithCancellation(ct).ConfigureAwait(false);
                    responseBytes = await ReadReplyAsync(networkStream, ct).ConfigureAwait(false);
                    lastEx = null;
                    break;
                }
                catch (IOException ex) { lastEx = ex; }
                catch (SocketException ex) { lastEx = ex; }
                var baseMs = (int)Math.Max(0, RetryBackoffBase.TotalMilliseconds);
                var jitter = new Random().Next(0, Math.Max(0, RetryJitterMaxMs));
                var delayMs = baseMs * (int)Math.Pow(2, attempt) + jitter;
                await Task.Delay(delayMs, ct).ConfigureAwait(false);
            }
            if (responseBytes.Length == 0 && lastEx != null) throw lastEx;
            var text = Encoding.UTF8.GetString(responseBytes);
            if (text.Contains('\uFFFD')) text = Encoding.GetEncoding("ISO-8859-1").GetString(responseBytes);
            text = Regex.Replace(text, "\r\n|\n|\r", "\n", RegexOptions.CultureInvariant | RegexOptions.Multiline);
            return text;
        }
        catch (OperationCanceledException) when (callerCancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (InvalidDataException ex)
        {
            using var collector = AssessmentCollector.ForAnalysis(_logger, this, category: "WHOIS", target: domain);
            _logger.WriteErrorCode(WhoisCodes.QueryFailed, "Error querying WHOIS server {0} for domain {1}: {2}", server, domain, ex.Message);
            return null;
        }
        catch
        {
            return null;
        }
    }

    /// <summary>
    /// Queries WHOIS servers for multiple domains in parallel.
    /// </summary>
    public async Task<List<WhoisAnalysis>> QueryWhoisServers(string[] domains, CancellationToken cancellationToken = default) {
        var tasks = domains.Select(async domain => {
            var analysis = new WhoisAnalysis { Timeout = Timeout };
            lock (_whoisServersLock) {
                foreach (var kvp in WhoisServers) {
                    if (!analysis.WhoisServers.ContainsKey(kvp.Key)) {
                        analysis.WhoisServers[kvp.Key] = kvp.Value;
                    }
                }
            }
            await analysis.QueryWhoisServer(domain, cancellationToken);
            return analysis;
        });
        return (await Task.WhenAll(tasks)).ToList();
    }

}
