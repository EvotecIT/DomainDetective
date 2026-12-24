using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Threading;
using System.Threading.Tasks;
using DnsClientX;
using DomainDetective.Helpers;
using DomainDetective.Security;

namespace DomainDetective;

/// <summary>
/// Reads the HTTPS records of a website and checks that the endpoints do what the records promise, including the
/// Encrypted Client Hello settings. Browsers use these records before they connect, so a wrong one can make a site slow or
/// unreachable while a normal web check still passes.
/// </summary>
public class HttpsRecordsAnalysis : IHasAssessments {
    private const int MaxRecordsPerName = 8;
    private const int LastKnownParameter = 9;

    /// <summary>Domain that was checked.</summary>
    public string? Subject { get; private set; }

    /// <summary>Names that were asked about.</summary>
    public IReadOnlyList<string> Names { get; private set; } = Array.Empty<string>();

    /// <summary>The records found, preferred ones first per name.</summary>
    public IReadOnlyList<HttpsServiceRecord> Records { get; private set; } = Array.Empty<HttpsServiceRecord>();

    /// <summary>Whether every DNS lookup of the records was answered.</summary>
    public bool LookupComplete { get; private set; }

    /// <summary>Longest wait for one connection.</summary>
    public TimeSpan Timeout { get; set; } = TimeSpan.FromSeconds(8);

    /// <summary>Assessment collection for report-friendly output.</summary>
    public List<Assessment> Assessments { get; private set; } = new();

    internal Func<IPAddress, int, string, Task<HttpsRecordProbeResult>>? CertificateOverride { get; set; }

    internal Func<IPAddress, int, string, Task<HttpsRecordProbeResult>>? Http2Override { get; set; }

    /// <summary>Checks the records of a domain and of its www name.</summary>
    /// <param name="domain">Domain to check.</param>
    /// <param name="dns">DNS settings for the lookups.</param>
    /// <param name="cancellationToken">Token to cancel the operation.</param>
    public async Task AnalyzeAsync(string domain, DnsConfiguration dns, CancellationToken cancellationToken = default) {
        if (dns == null) { throw new ArgumentNullException(nameof(dns)); }
        Reset();
        Subject = DomainHelper.ValidateIdn(domain);
        Names = Subject.StartsWith("www.", StringComparison.OrdinalIgnoreCase) ? new[] { Subject } : new[] { Subject, "www." + Subject };
        LookupComplete = true;
        var records = new List<HttpsServiceRecord>();
        foreach (string name in Names) {
            DnsAnswer[]? answers = await LookupAsync(dns, name, DnsRecordType.HTTPS, cancellationToken).ConfigureAwait(false);
            if (answers == null) {
                LookupComplete = false;
                Add(AssessmentSeverity.Warning, HttpsRecordCodes.QueryFailed, "The HTTPS records could not be looked up", name);
                continue;
            }
            List<HttpsServiceRecord> found = answers.Take(MaxRecordsPerName).Select(answer => Read(name, answer)).OrderBy(static record => record.Priority).ToList();
            records.AddRange(found);
            await CheckAsync(name, found, dns, cancellationToken).ConfigureAwait(false);
        }
        Records = records;
        if (records.Count == 0 && LookupComplete) {
            Add(AssessmentSeverity.Info, HttpsRecordCodes.NotPublished, "No HTTPS records are published", Subject);
        }
    }

    internal void Reset() {
        Subject = null;
        Names = Array.Empty<string>();
        Records = Array.Empty<HttpsServiceRecord>();
        LookupComplete = false;
        Assessments = new List<Assessment>();
    }

    private HttpsServiceRecord Read(string name, DnsAnswer answer) {
        var record = new HttpsServiceRecord { Name = name, Value = answer.Data, Target = name };
        if (DnsRecordFactory.Create(answer, false) is not SvcbRecord data) {
            Add(AssessmentSeverity.Error, HttpsRecordCodes.Malformed, "An HTTPS record is malformed, so browsers ignore it", name);
            return record;
        }
        record.Valid = true;
        record.Priority = data.Priority;
        record.IsAlias = data.IsAliasMode;
        // "." is the owner of the record, which is another name when a CNAME led to it.
        string owner = string.IsNullOrWhiteSpace(answer.Name) ? name : answer.Name.TrimEnd('.');
        record.Target = data.Target.Trim('.').Length == 0 ? owner : data.Target.TrimEnd('.');
        if (data.IsAliasMode) {
            return record;
        }
        record.Alpn = data.Alpn.ToArray();
        record.Port = data.Port;
        record.AddressHints = data.Ipv4Hints.Concat(data.Ipv6Hints).Select(static address => address.ToString()).ToArray();
        if (data.MandatoryKeys.Any(static key => key > LastKnownParameter)) {
            Add(AssessmentSeverity.Warning, HttpsRecordCodes.Malformed, "An HTTPS record requires a parameter that browsers do not know, so they ignore the record", name);
        }
        if (data.Parameters.TryGetValue(5, out SvcbParameter? ech)) {
            record.HasEch = true;
            bool parsed = EchConfig.TryParseList(ech.Value, out IReadOnlyList<EchConfig> configs, out string? error);
            record.EchConfigs = configs;
            if (!parsed) {
                Add(AssessmentSeverity.Error, HttpsRecordCodes.EchMalformed, $"The ECH configuration cannot be read: {error}", name);
            } else if (!configs.Any(static config => config.Usable)) {
                Add(AssessmentSeverity.Warning, HttpsRecordCodes.EchUnusable, "No ECH configuration can be used by current browsers", name);
            }
        }
        return record;
    }

    private async Task CheckAsync(string name, List<HttpsServiceRecord> records, DnsConfiguration dns, CancellationToken token) {
        List<HttpsServiceRecord> valid = records.Where(static record => record.Valid).ToList();
        int aliases = valid.Count(static record => record.IsAlias);
        if (aliases > 1 || aliases == 1 && valid.Count > 1) {
            Add(AssessmentSeverity.Warning, HttpsRecordCodes.AliasConflict, aliases > 1
                ? "Several alias records are published, and browsers pick one at random"
                : "An alias record is published next to other HTTPS records, which browsers then ignore", name);
        }
        int before = Assessments.Count;
        foreach (HttpsServiceRecord record in valid) {
            if (record.IsAlias && string.Equals(record.Target, name, StringComparison.OrdinalIgnoreCase)) {
                Add(AssessmentSeverity.Warning, HttpsRecordCodes.TargetUnresolved, "An alias record without a target says that the site does not exist", name);
                continue;
            }
            await CheckAsync(record, dns, token).ConfigureAwait(false);
        }
        if (valid.Count > 0 && Assessments.Count == before) {
            Add(AssessmentSeverity.Info, HttpsRecordCodes.Published, "No problems were found in the HTTPS records", name);
        }
        if (valid.Any(static record => record.EchConfigs.Any(static config => config.Usable) && record.EchPublicNameTrusted != false)) {
            Add(AssessmentSeverity.Info, HttpsRecordCodes.EchPublished, "ECH is published, so browsers can hide the host name from the network", name);
        }
    }

    private async Task CheckAsync(HttpsServiceRecord record, DnsConfiguration dns, CancellationToken token) {
        DnsAnswer[]? ipv4 = await LookupAsync(dns, record.Target, DnsRecordType.A, token).ConfigureAwait(false);
        DnsAnswer[]? ipv6 = await LookupAsync(dns, record.Target, DnsRecordType.AAAA, token).ConfigureAwait(false);
        if (ipv4 == null || ipv6 == null) {
            Add(AssessmentSeverity.Warning, HttpsRecordCodes.QueryFailed, $"The addresses of {record.Target} could not be looked up", record.Name);
        }
        List<IPAddress> addresses = Addresses(ipv4).Concat(Addresses(ipv6)).ToList();
        if (addresses.Count == 0 && ipv4 != null && ipv6 != null && !await IsAliasChainAsync(record, dns, token).ConfigureAwait(false)) {
            Add(AssessmentSeverity.Error, HttpsRecordCodes.TargetUnresolved, $"An HTTPS record points to {record.Target}, which has no address", record.Name);
            return;
        }
        if (record.IsAlias) {
            return;
        }
        List<IPAddress> hints = record.AddressHints.Select(IPAddress.Parse).ToList();
        CheckHints(record, hints, addresses, AddressFamily.InterNetwork, ipv4 != null);
        CheckHints(record, hints, addresses, AddressFamily.InterNetworkV6, ipv6 != null);

        // Browsers may connect to a hint before the address lookup returns, so hints come first. IPv4 works from most networks.
        IPAddress? address = hints.Concat(addresses).Where(PublicNetworkTargetValidator.IsPublicAddress)
            .OrderBy(static candidate => candidate.AddressFamily == AddressFamily.InterNetwork ? 0 : 1).FirstOrDefault();
        if (address != null) {
            await ConnectAsync(record, address, token).ConfigureAwait(false);
        }
    }

    private void CheckHints(HttpsServiceRecord record, List<IPAddress> hints, List<IPAddress> addresses, AddressFamily family, bool known) {
        List<IPAddress> mine = hints.Where(hint => hint.AddressFamily == family).ToList();
        if (mine.Count == 0) {
            return;
        }
        if (mine.Any(static hint => !PublicNetworkTargetValidator.IsPublicAddress(hint))) {
            Add(AssessmentSeverity.Warning, HttpsRecordCodes.HintNotPublic, "An HTTPS record suggests an address that is not public", record.Name);
        }
        // Providers rotate addresses, so a partial overlap is normal.
        if (known && !mine.Any(addresses.Contains)) {
            string type = family == AddressFamily.InterNetwork ? "IPv4" : "IPv6";
            Add(AssessmentSeverity.Warning, HttpsRecordCodes.HintMismatch, $"The {type} addresses in an HTTPS record differ from those of {record.Target}", record.Name);
        }
    }

    private async Task ConnectAsync(HttpsServiceRecord record, IPAddress address, CancellationToken token) {
        int port = record.Port ?? 443;
        string endpoint = address.AddressFamily == AddressFamily.InterNetworkV6 ? $"[{address}]:{port}" : $"{address}:{port}";
        string[] publicNames = record.EchConfigs.Where(static config => config.Usable).Select(static config => config.PublicName!)
            .Distinct(StringComparer.OrdinalIgnoreCase).Take(3).ToArray();
        bool offersHttp2 = record.Alpn.Contains("h2", StringComparer.Ordinal);
        // The certificate for the site itself belongs to the certificate check. It is read here only to see whether the port answers.
        bool portOnly = !offersHttp2 && publicNames.Length == 0 && record.Port != null;
        if (!offersHttp2 && publicNames.Length == 0 && !portOnly) {
            return;
        }
        record.CheckedAddress = address.ToString();
        Task<HttpsRecordProbeResult>? http2 = offersHttp2
            ? Http2Override?.Invoke(address, port, record.Name) ?? HttpsRecordProbe.Http2Async(address, port, record.Name, Timeout, token) : null;
        var certificates = (portOnly ? new[] { record.Name } : publicNames)
            .Select(name => CertificateOverride?.Invoke(address, port, name) ?? HttpsRecordProbe.CertificateAsync(address, port, name, Timeout, token)).ToArray();
        await Task.WhenAll(http2 == null ? certificates : certificates.Concat(new[] { http2 })).ConfigureAwait(false);

        HttpsRecordProbeResult[] results = certificates.Select(static task => task.Result).ToArray();
        if (http2?.Result == HttpsRecordProbeResult.Refused || results.Contains(HttpsRecordProbeResult.Refused)) {
            Add(AssessmentSeverity.Error, HttpsRecordCodes.EndpointRefused, $"An HTTPS record sends browsers to {endpoint}, which refuses connections", record.Name);
            return;
        }
        if (http2 != null) {
            record.Http2Negotiated = Known(http2.Result);
            if (record.Http2Negotiated == false) {
                Add(AssessmentSeverity.Warning, HttpsRecordCodes.Http2NotNegotiated, "An HTTPS record offers HTTP/2, but the server does not negotiate it", record.Name);
            }
        }
        if (publicNames.Length > 0) {
            string[] untrusted = publicNames.Where((_, i) => results[i] == HttpsRecordProbeResult.Denied).ToArray();
            record.EchPublicNameTrusted = untrusted.Length > 0 ? false : results.Contains(HttpsRecordProbeResult.Unknown) ? null : true;
            if (untrusted.Length > 0) {
                Add(AssessmentSeverity.Warning, HttpsRecordCodes.EchPublicNameUntrusted,
                    $"The server has no valid certificate for the ECH public name {string.Join(", ", untrusted)}, so browsers with an old key cannot recover", record.Name);
            }
        }
        if (results.Contains(HttpsRecordProbeResult.Unknown)) {
            Add(AssessmentSeverity.Warning, HttpsRecordCodes.ProbeFailed, $"The server at {endpoint} could not be checked", record.Name);
        }
    }

    private static bool? Known(HttpsRecordProbeResult result) =>
        result == HttpsRecordProbeResult.Confirmed ? true : result == HttpsRecordProbeResult.Denied ? false : null;

    /// <summary>An alias target may have HTTPS records of its own that lead further.</summary>
    private static async Task<bool> IsAliasChainAsync(HttpsServiceRecord record, DnsConfiguration dns, CancellationToken token) {
        if (!record.IsAlias) {
            return false;
        }
        DnsAnswer[]? next = await LookupAsync(dns, record.Target, DnsRecordType.HTTPS, token).ConfigureAwait(false);
        return next == null || next.Length > 0;
    }

    private static IEnumerable<IPAddress> Addresses(DnsAnswer[]? answers) =>
        (answers ?? Array.Empty<DnsAnswer>()).Select(static answer => IPAddress.TryParse(answer.Data, out IPAddress? address) ? address : null).OfType<IPAddress>();

    /// <summary>Answers of the type itself, without the CNAME records that led to them; null when the lookup failed.</summary>
    private static async Task<DnsAnswer[]?> LookupAsync(DnsConfiguration dns, string name, DnsRecordType type, CancellationToken token) {
        try {
            DnsAnswer[] answers = await dns.QueryPolicyDNS(name, type, cancellationToken: token).ConfigureAwait(false);
            return answers.Where(answer => answer.Type == type).ToArray();
        } catch (Exception ex) when (!ExceptionHelper.IsFatal(ex) && !token.IsCancellationRequested) {
            return null;
        }
    }

    private void Add(AssessmentSeverity severity, string code, string message, string? target) =>
        Assessments.Add(new Assessment { Severity = severity, Code = code, Message = message, Target = target, Category = "HttpsRecords" });
}
