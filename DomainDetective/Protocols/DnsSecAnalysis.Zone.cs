using DnsClientX;
using DomainDetective.Helpers;
using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Threading.Tasks;

namespace DomainDetective;

/// <summary>What one authoritative name server publishes about DNSSEC. Signature dates and key tags are compared; the signatures themselves are verified only for the answer of the resolver.</summary>
public sealed class DnssecNameServerResult {
    /// <summary>Name of the server.</summary>
    public string NameServer { get; internal set; } = string.Empty;
    /// <summary>Address that was asked, or empty when the name has none.</summary>
    public string Address { get; internal set; } = string.Empty;
    /// <summary>Whether the server gave an authoritative answer for the keys of the zone.</summary>
    public bool Answered { get; internal set; }
    /// <summary>Whether the server also answered with the SOA record, whose signature shows that the zone data is signed and current.</summary>
    public bool Complete { get; internal set; }
    /// <summary>Tags of the DNSKEY records.</summary>
    public IReadOnlyList<int> KeyTags { get; internal set; } = Array.Empty<int>();
    /// <summary>Whether a key matches a DS record at the parent; null without DS records or an answer.</summary>
    public bool? MatchesDs { get; internal set; }
    /// <summary>When the first signature of the DNSKEY and SOA records expires.</summary>
    public DateTimeOffset? SignatureExpiration { get; internal set; }
    /// <summary>CDS records.</summary>
    public IReadOnlyList<string> CdsRecords { get; internal set; } = Array.Empty<string>();
    /// <summary>CDNSKEY records.</summary>
    public IReadOnlyList<string> CdnskeyRecords { get; internal set; } = Array.Empty<string>();
    /// <summary>What is wrong with this server, or null.</summary>
    public string? Problem { get; internal set; }
}

public partial class DnsSecAnalysis {
    private static readonly TimeSpan NameServerBudget = TimeSpan.FromSeconds(6);
    private static readonly DnsRecordType[] NameServerTypes = { DnsRecordType.DNSKEY, DnsRecordType.SOA, DnsRecordType.CDS, DnsRecordType.CDNSKEY };

    /// <summary>DNSSEC data of each authoritative name server of the zone, one address per server.</summary>
    public IReadOnlyList<DnssecNameServerResult> NameServers { get; private set; } = Array.Empty<DnssecNameServerResult>();
    /// <summary>CDS records, which tell the parent zone which DS records to publish.</summary>
    public IReadOnlyList<string> CdsRecords { get; private set; } = Array.Empty<string>();
    /// <summary>CDNSKEY records, which tell the parent zone for which keys to publish DS records.</summary>
    public IReadOnlyList<string> CdnskeyRecords { get; private set; } = Array.Empty<string>();
    /// <summary>Extra hash iterations of the NSEC3 records, or null when the zone does not announce NSEC3 parameters. RFC 9276 requires 0.</summary>
    public int? Nsec3Iterations { get; private set; }

    /// <summary>Asks one name server address; null stands for no authoritative answer.</summary>
    internal Func<string, string, DnsRecordType, CancellationToken, Task<DnsResponse?>>? QueryNameServerOverride { get; set; }

    /// <summary>Compares the CDS and CDNSKEY records with the keys of the zone and the DS records at the parent (RFC 7344, RFC 8078).</summary>
    private void InspectChildRecords(string zone, InternalLogger logger) {
        var keys = DnsKeys.Select(ZoneKey.Parse).Where(key => key != null).Select(key => key!).ToArray();
        var cds = CdsRecords.Select(DsData.Parse).Where(record => record != null).Select(record => record!).ToArray();
        var cdnskeys = CdnskeyRecords.Select(ZoneKey.Parse).Where(key => key != null).Select(key => key!).ToArray();

        if (cds.Any(record => record.Algorithm == 0) || cdnskeys.Any(key => key.Algorithm == 0)) {
            if (DsRecords.Count > 0) {
                logger.WriteWarningCode(DnssecCodes.CdsDelete, "The CDS or CDNSKEY records of {0} ask the parent zone to remove its DS records, which turns DNSSEC off", zone);
            }
            return;
        }
        if (cds.Length == 0 && cdnskeys.Length == 0) {
            return;
        }

        if (cds.Length > 0 && cdnskeys.Length > 0
            && (cds.Any(record => !cdnskeys.Any(key => key.Tag == record.Tag && key.Algorithm == record.Algorithm))
                || cdnskeys.Any(key => !cds.Any(record => key.Tag == record.Tag && key.Algorithm == record.Algorithm)))) {
            logger.WriteWarningCode(DnssecCodes.CdsInconsistent, "The CDS and CDNSKEY records of {0} name different keys", zone);
        }

        // Records for a key that is published later are allowed, as long as one key works already.
        bool usable = (cds.Length == 0 || cds.Any(record => keys.Any(key => record.Matches(zone, key))))
            && (cdnskeys.Length == 0 || cdnskeys.Any(wanted => keys.Any(key => key.SameKey(wanted))));
        if (!usable) {
            logger.WriteWarningCode(DnssecCodes.CdsUnusable, "The CDS or CDNSKEY records of {0} match none of its keys; a parent zone that follows them would break DNSSEC", zone);
            return;
        }

        if (!DsRecordsRead) {
            return;
        }
        var wantedTags = (cds.Length > 0 ? cds.Select(record => record.Tag) : cdnskeys.Select(key => key.Tag)).Distinct().OrderBy(tag => tag).ToArray();
        var parentTags = DsRecords.Select(DsData.Parse).Where(record => record != null).Select(record => record!.Tag).Distinct().OrderBy(tag => tag).ToArray();
        if (!wantedTags.SequenceEqual(parentTags)) {
            logger.WriteInformationCode(DnssecCodes.CdsPending, "The CDS or CDNSKEY records of {0} ask for DS records with key tag {1}, the parent zone has {2}",
                zone, string.Join(", ", wantedTags), parentTags.Length == 0 ? "none" : string.Join(", ", parentTags));
        }
    }

    private void InspectNsec3Parameters(string zone, IEnumerable<string> records, InternalLogger logger) {
        foreach (string record in records) {
            string[] parts = record.Split(new[] { ' ' }, StringSplitOptions.RemoveEmptyEntries);
            if (parts.Length >= 3 && int.TryParse(parts[2], NumberStyles.None, CultureInfo.InvariantCulture, out int iterations)) {
                Nsec3Iterations = Math.Max(Nsec3Iterations ?? 0, iterations);
            }
        }
        if (Nsec3Iterations > 0) {
            logger.WriteWarningCode(DnssecCodes.Nsec3Iterations, "The NSEC3 records of {0} use {1} extra hash iterations; resolvers may treat the zone as unsigned or refuse its answers", zone, Nsec3Iterations);
        }
    }

    /// <summary>Asks every authoritative name server for the DNSSEC data of the zone and reports those that would break validation.</summary>
    private async Task InspectNameServersAsync(string zone, DnsMultiResolver? resolver,
        Func<string, DnsRecordType, CancellationToken, Task<DnsResponse>>? responseOverride, InternalLogger logger, CancellationToken ct) {
        if (QueryNameServerOverride == null && (responseOverride != null || RuntimeInformation.IsOSPlatform(OSPlatform.Create("BROWSER")))) {
            return;
        }
        using var budget = CancellationTokenSource.CreateLinkedTokenSource(ct);
        budget.CancelAfter(NameServerBudget);

        async Task<T?> WithinBudgetAsync<T>(Func<Task<T?>> query) where T : class {
            try {
                return await query().ConfigureAwait(false);
            } catch (OperationCanceledException) when (!ct.IsCancellationRequested) {
                return null;
            }
        }
        async Task<string[]> LookupAsync(string name, DnsRecordType type) {
            DnsResponse? response = await WithinBudgetAsync<DnsResponse>(async () =>
                await Resolve(resolver, name, type, responseOverride, budget.Token, optional: true).ConfigureAwait(false)).ConfigureAwait(false);
            return response == null ? Array.Empty<string>() : Values(response, type).ToArray();
        }

        string[] names = (await LookupAsync(zone, DnsRecordType.NS).ConfigureAwait(false))
            .Select(name => name.TrimEnd('.')).Where(name => name.Length > 0).Distinct(StringComparer.OrdinalIgnoreCase)
            .OrderBy(name => name, StringComparer.OrdinalIgnoreCase).ToArray();
        if (names.Length == 0) {
            logger.WriteInformationCode(DnssecCodes.NameServerNotChecked, "DNSSEC could not be checked on the name servers of {0}, because their names could not be looked up", zone);
            return;
        }
        string[] addresses = await AuthoritativeDnsProbes.RunAsync(names, async name => {
            foreach (DnsRecordType type in new[] { DnsRecordType.A, DnsRecordType.AAAA }) {
                AddressFamily family = type == DnsRecordType.A ? AddressFamily.InterNetwork : AddressFamily.InterNetworkV6;
                string? address = (await LookupAsync(name, type).ConfigureAwait(false))
                    .FirstOrDefault(value => IPAddress.TryParse(value, out var ip) && ip.AddressFamily == family);
                if (address != null) {
                    return address;
                }
            }
            return string.Empty;
        }, cancellationToken: ct).ConfigureAwait(false);

        var probes = names.SelectMany((_, server) => NameServerTypes.Select(type => (Server: server, Type: type)))
            .Where(probe => addresses[probe.Server].Length > 0).ToArray();
        Func<string, string, DnsRecordType, CancellationToken, Task<DnsResponse?>> query = QueryNameServerOverride
            ?? ((address, name, type, token) => AuthoritativeDnsProbes.QueryAsync(address, name, type, cancellationToken: token, requestDnsSec: true));
        DnsResponse?[] responses = await AuthoritativeDnsProbes.RunAsync(probes, probe =>
            WithinBudgetAsync(() => query(addresses[probe.Server], zone, probe.Type, budget.Token)), cancellationToken: ct).ConfigureAwait(false);
        ct.ThrowIfCancellationRequested();

        var results = new List<DnssecNameServerResult>();
        var problems = new List<(string Code, DnssecNameServerResult Server)>();
        for (int server = 0; server < names.Length; server++) {
            DnsResponse? Reply(DnsRecordType type) => responses.Where((_, index) => probes[index].Server == server && probes[index].Type == type).FirstOrDefault();
            var result = new DnssecNameServerResult { NameServer = names[server], Address = addresses[server] };
            results.Add(result);
            if (Reply(DnsRecordType.CDS) is { } cds) {
                result.CdsRecords = Values(cds, DnsRecordType.CDS);
            }
            if (Reply(DnsRecordType.CDNSKEY) is { } cdnskey) {
                result.CdnskeyRecords = Values(cdnskey, DnsRecordType.CDNSKEY);
            }
            if (Reply(DnsRecordType.DNSKEY) is not { } keyReply) {
                continue;
            }
            DnsResponse? soaReply = Reply(DnsRecordType.SOA);
            result.Answered = true;
            result.Complete = soaReply != null;
            string? code = InspectNameServer(zone, result, keyReply, soaReply, DateTimeOffset.UtcNow);
            if (code != null) {
                problems.Add((code, result));
            }
        }
        NameServers = results;

        foreach (var problem in problems) {
            logger.WriteErrorCode(problem.Code, "Name server {0} ({1}) {2}", problem.Server.NameServer, problem.Server.Address, problem.Server.Problem);
        }
        var signed = results.Where(result => result.KeyTags.Count > 0).ToArray();
        if (signed.Select(result => string.Join(",", result.KeyTags)).Distinct().Count() > 1) {
            logger.WriteWarningCode(DnssecCodes.NameServerKeysDiffer, "The name servers of {0} publish different DNSKEY records: {1}", zone,
                string.Join("; ", signed.GroupBy(result => string.Join(", ", result.KeyTags)).Select(group => $"{group.Key} on {string.Join(", ", group.Select(result => result.NameServer))}")));
        }
        // A server that did not answer this question cannot be told apart from one without records, so only complete answers are compared.
        bool ChildRecordsRead(int server) => responses.Where((response, index) => probes[index].Server == server
            && (probes[index].Type == DnsRecordType.CDS || probes[index].Type == DnsRecordType.CDNSKEY)).Count(response => response != null) == 2;
        static string Normalize(IEnumerable<string> records) => string.Join("|", records.OrderBy(record => record, StringComparer.OrdinalIgnoreCase)).ToUpperInvariant();
        if (results.Where((_, server) => ChildRecordsRead(server))
                .Select(result => Normalize(result.CdsRecords) + "/" + string.Join("|", result.CdnskeyRecords.OrderBy(record => record, StringComparer.Ordinal))).Distinct().Count() > 1) {
            logger.WriteWarningCode(DnssecCodes.NameServerCdsDiffer, "The name servers of {0} publish different CDS or CDNSKEY records, so the parent zone must not act on them", zone);
        }
        string[] silent = results.Where(result => !result.Answered || !result.Complete && result.Problem == null && DsRecords.Count > 0).Select(result => result.NameServer).ToArray();
        if (silent.Length > 0) {
            logger.WriteInformationCode(DnssecCodes.NameServerNotChecked, "DNSSEC could not be checked completely on {0} of {1} name servers of {2}: {3}",
                silent.Length, results.Count, zone, string.Join(", ", silent));
        }
    }

    /// <summary>Fills in the result of one server and returns the code of its problem, or null.</summary>
    private string? InspectNameServer(string zone, DnssecNameServerResult result, DnsResponse keyReply, DnsResponse? soaReply, DateTimeOffset now) {
        ZoneKey[] keys = Values(keyReply, DnsRecordType.DNSKEY).Select(ZoneKey.Parse).Where(key => key != null).Select(key => key!).ToArray();
        result.KeyTags = keys.Select(key => key.Tag).Distinct().OrderBy(tag => tag).ToArray();
        var parent = DsRecords.Select(DsData.Parse).Where(record => record != null).Select(record => record!).ToArray();
        if (parent.Length == 0) {
            // Without DS records at the parent zone nobody validates these answers.
            return null;
        }
        if (keys.Length == 0) {
            result.MatchesDs = false;
            result.Problem = "answers without DNSKEY records, although the zone is signed";
            return DnssecCodes.NameServerUnsigned;
        }
        // Digests that cannot be computed here say nothing.
        var known = parent.Where(record => record.DigestKnown).ToArray();
        if (known.Length > 0) {
            result.MatchesDs = known.Any(record => keys.Any(key => record.Matches(zone, key)));
        }

        var signatures = new List<(string Type, RrsigInfo[] Signatures)> { ("DNSKEY", SignaturesOf(keyReply, "DNSKEY")) };
        if (soaReply != null) {
            signatures.Add(("SOA", SignaturesOf(soaReply, "SOA")));
        }
        DateTimeOffset[] ends = signatures.SelectMany(set => set.Signatures).Select(signature => signature.Expiration).Where(end => end != DateTimeOffset.MinValue).ToArray();
        result.SignatureExpiration = ends.Length > 0 ? ends.Min() : null;

        if (result.MatchesDs == false && known.Length == parent.Length) {
            result.Problem = "has no key that matches the DS records at the parent zone";
            return DnssecCodes.NameServerDsMismatch;
        }
        foreach (var set in signatures) {
            if (set.Signatures.Length == 0) {
                result.Problem = $"answers without a signature for the {set.Type} records";
                return DnssecCodes.NameServerUnsigned;
            }
            if (!set.Signatures.Any(signature => signature.Expiration > now && signature.Inception <= now)) {
                result.Problem = set.Signatures.All(signature => signature.Inception > now)
                    ? $"sends a signature for the {set.Type} records that is not valid yet"
                    : string.Format(CultureInfo.InvariantCulture, "sends a signature for the {0} records that expired on {1:yyyy-MM-dd}", set.Type, set.Signatures.Max(signature => signature.Expiration));
                return DnssecCodes.NameServerSignatureExpired;
            }
        }
        return null;
    }

    private static RrsigInfo[] SignaturesOf(DnsResponse response, string type) => Values(response, DnsRecordType.RRSIG)
        .Where(record => record.StartsWith(type + " ", StringComparison.OrdinalIgnoreCase)).Select(ParseRrsig).ToArray();

    /// <summary>One DNSKEY or CDNSKEY record.</summary>
    internal sealed class ZoneKey {
        private readonly byte[] _data;
        private ZoneKey(byte[] data, int algorithm) {
            _data = data;
            Algorithm = algorithm;
            // RFC 4034 appendix B. The tag of the retired algorithm 1 is computed differently and no longer matters.
            int sum = 0;
            for (int i = 0; i < data.Length; i++) {
                sum += (i & 1) == 0 ? data[i] << 8 : data[i];
            }
            Tag = (sum + (sum >> 16)) & 0xffff;
        }

        internal int Tag { get; }
        internal int Algorithm { get; }

        internal bool SameKey(ZoneKey other) => _data.SequenceEqual(other._data);

        internal string? Digest(string zone, int type) {
            using HashAlgorithm? hash = type switch { 1 => SHA1.Create(), 2 => SHA256.Create(), 4 => SHA384.Create(), _ => null };
            return hash == null ? null
                : BitConverter.ToString(hash.ComputeHash(WireName(zone).Concat(_data).ToArray())).Replace("-", string.Empty);
        }

        private static IEnumerable<byte> WireName(string zone) => zone.Split(new[] { '.' }, StringSplitOptions.RemoveEmptyEntries)
            .SelectMany(label => new[] { (byte)label.Length }.Concat(Encoding.ASCII.GetBytes(label.ToLowerInvariant()))).Concat(new byte[] { 0 });

        internal static ZoneKey? Parse(string record) {
            string[] parts = record.Split(new[] { ' ' }, 4, StringSplitOptions.RemoveEmptyEntries);
            if (parts.Length < 4 || !ushort.TryParse(parts[0], out ushort flags) || !byte.TryParse(parts[1], out byte protocol) || ParseAlgorithm(parts[2]) is not { } algorithm) {
                return null;
            }
            try {
                byte[] key = Convert.FromBase64String(parts[3].Replace(" ", string.Empty));
                return new ZoneKey(new[] { (byte)(flags >> 8), (byte)flags, protocol, algorithm }.Concat(key).ToArray(), algorithm);
            } catch (FormatException) {
                return null;
            }
        }
    }

    /// <summary>One DS or CDS record.</summary>
    internal sealed class DsData {
        private DsData(int tag, int algorithm, int digestType, string digest) {
            Tag = tag;
            Algorithm = algorithm;
            _digestType = digestType;
            _digest = digest;
        }

        private readonly int _digestType;
        private readonly string _digest;
        internal int Tag { get; }
        internal int Algorithm { get; }
        internal bool DigestKnown => _digestType is 1 or 2 or 4;

        internal bool Matches(string zone, ZoneKey key) => key.Tag == Tag && key.Algorithm == Algorithm
            && (!DigestKnown || string.Equals(key.Digest(zone, _digestType), _digest, StringComparison.OrdinalIgnoreCase));

        internal static DsData? Parse(string record) {
            string[] parts = record.Split(new[] { ' ' }, 4, StringSplitOptions.RemoveEmptyEntries);
            return parts.Length == 4 && ushort.TryParse(parts[0], out ushort tag) && ParseAlgorithm(parts[1]) is { } algorithm && byte.TryParse(parts[2], out byte digestType)
                ? new DsData(tag, algorithm, digestType, parts[3].Replace(" ", string.Empty)) : null;
        }
    }

    /// <summary>Reads an algorithm written as a number or by name; 0 stands for the request to remove the DS records.</summary>
    private static byte? ParseAlgorithm(string value) {
        if (byte.TryParse(value, out byte number)) {
            return number;
        }
        int known = AlgorithmNumber(value);
        return known > 0 ? (byte)known : string.Equals(value, "DELETE", StringComparison.OrdinalIgnoreCase) ? (byte)0 : null;
    }
}
