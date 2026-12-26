using DnsClientX;
using DomainDetective.Helpers;
using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Net;
using System.Threading;
using System.Threading.Tasks;

namespace DomainDetective.Network;

/// <summary>
/// Classifies the DNS state of host names: public or internal addresses, missing names, aliases to missing targets,
/// and resolver failures. Each name costs one A and one AAAA query. When their answers leave out the CNAME records,
/// a missing name costs one more query and an alias one more for each link.
/// </summary>
public sealed class HostDnsStateResolver {
    private const int MaxHostNameLength = 253;

    /// <summary>DNS configuration used for all queries. Set <see cref="DnsConfiguration.QueryDnsResponseOverride"/> for deterministic callers.</summary>
    public DnsConfiguration DnsConfiguration { get; set; } = new();

    /// <summary>Maximum number of CNAME links accepted before the result is reported as <see cref="HostDnsState.Unknown"/>.</summary>
    public int MaxCnameDepth { get; set; } = 16;

    /// <summary>Time allowed for each A or AAAA query before it counts as a timeout.</summary>
    public TimeSpan QueryTimeout { get; set; } = TimeSpan.FromSeconds(5);

    /// <summary>Maximum number of names resolved at once by <see cref="ResolveManyAsync"/>. Each name runs its A and AAAA queries together.</summary>
    public int MaxConcurrency { get; set; } = 16;

    /// <summary>
    /// Platform suffixes used for <see cref="HostDnsStateResult.PlatformSuffix"/>. Null uses the takeover provider list
    /// shared with <see cref="TakeoverCnameAnalysis"/>.
    /// </summary>
    public IReadOnlyCollection<string>? PlatformSuffixes { get; set; }

    /// <summary>Classifies one host name. Invalid names produce <see cref="HostDnsState.Unknown"/> rather than an exception.</summary>
    /// <param name="hostName">Fully qualified host name; a trailing dot is ignored.</param>
    /// <param name="cancellationToken">Stops the lookup.</param>
    public Task<HostDnsStateResult> ResolveAsync(string hostName, CancellationToken cancellationToken = default) {
        ValidateSettings();
        return ResolveCoreAsync(hostName, cancellationToken);
    }

    /// <summary>Classifies many host names with at most <see cref="MaxConcurrency"/> names in flight. Results keep the input order.</summary>
    /// <param name="hostNames">Host names to classify.</param>
    /// <param name="cancellationToken">Stops the batch.</param>
    public async Task<IReadOnlyList<HostDnsStateResult>> ResolveManyAsync(
        IEnumerable<string> hostNames,
        CancellationToken cancellationToken = default) {
        if (hostNames == null) {
            throw new ArgumentNullException(nameof(hostNames));
        }
        ValidateSettings();
        if (MaxConcurrency < 1) {
            throw new ArgumentOutOfRangeException(nameof(MaxConcurrency), "MaxConcurrency must be at least 1.");
        }
        string[] names = hostNames.ToArray();
        if (names.Length == 0) {
            return Array.Empty<HostDnsStateResult>();
        }
        return await BoundedAsync.RunAsync(names, name => ResolveCoreAsync(name, cancellationToken), MaxConcurrency, cancellationToken)
            .ConfigureAwait(false);
    }

    private void ValidateSettings() {
        if (MaxCnameDepth < 1 || MaxCnameDepth > 128) {
            throw new ArgumentOutOfRangeException(nameof(MaxCnameDepth), "MaxCnameDepth must be between 1 and 128.");
        }
        if (QueryTimeout <= TimeSpan.Zero || QueryTimeout.TotalMilliseconds > int.MaxValue) {
            throw new ArgumentOutOfRangeException(nameof(QueryTimeout), "QueryTimeout must be positive and at most int.MaxValue milliseconds.");
        }
    }

    private async Task<HostDnsStateResult> ResolveCoreAsync(string? hostName, CancellationToken cancellationToken) {
        cancellationToken.ThrowIfCancellationRequested();
        string host = Normalize(hostName);

        if (IPAddress.TryParse(host, out IPAddress? literal) && literal != null) {
            var address = CreateAddress(literal, literal.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork
                ? DnsRecordType.A : DnsRecordType.AAAA, ttl: 0);
            return new HostDnsStateResult {
                HostName = host,
                FinalTarget = host,
                State = address.IsInternal ? HostDnsState.ResolvesInternalOnly : HostDnsState.Resolves,
                Addresses = new[] { address },
                ObservedAtUtc = DateTimeOffset.UtcNow,
                Errors = new[] { "The host is an IP address literal; no DNS lookup was made." }
            };
        }

        if (!IsValidHostName(host)) {
            return new HostDnsStateResult {
                HostName = host,
                FinalTarget = host,
                State = HostDnsState.Unknown,
                ObservedAtUtc = DateTimeOffset.UtcNow,
                Errors = new[] { $"'{hostName}' is not a valid host name." }
            };
        }

        Task<QueryOutcome> aTask = QueryAsync(host, DnsRecordType.A, cancellationToken);
        Task<QueryOutcome> aaaaTask = QueryAsync(host, DnsRecordType.AAAA, cancellationToken);
        QueryOutcome[] outcomes = await Task.WhenAll(aTask, aaaaTask).ConfigureAwait(false);
        var (aliases, failure) = await ReadAliasesAsync(host, outcomes, cancellationToken).ConfigureAwait(false);
        // With a part of the chain missing, nobody knows which name the address answers belong to.
        return Classify(host, (failure ?? outcomes[0]).With(aliases), (failure ?? outcomes[1]).With(aliases));
    }

    /// <summary>
    /// Follows the aliases of <paramref name="host"/> when an answer can only be explained by one that it does not contain:
    /// addresses that belong to another name, or no addresses at all. Clients often return only the records of the requested type.
    /// </summary>
    private async Task<(DnsAnswer[] Aliases, QueryOutcome? Failure)> ReadAliasesAsync(string host, QueryOutcome[] outcomes, CancellationToken cancellationToken) {
        DnsAnswer[] answers = outcomes.SelectMany(outcome => outcome.Answers).ToArray();
        bool addressed = answers.Any(answer => answer.Type is DnsRecordType.A or DnsRecordType.AAAA && OwnedBy(answer, host, allowOwnerless: true));
        if (addressed || answers.Any(answer => answer.Type == DnsRecordType.CNAME) || !outcomes.Any(Completed)) {
            return (Array.Empty<DnsAnswer>(), null);
        }
        var aliases = new List<DnsAnswer>();
        var visited = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        // One more than allowed, so that a longer chain is seen as too long.
        for (string cursor = host; visited.Count <= MaxCnameDepth && visited.Add(cursor);) {
            QueryOutcome outcome = await QueryAsync(cursor, DnsRecordType.CNAME, cancellationToken).ConfigureAwait(false);
            if (!Completed(outcome)) {
                return (aliases.ToArray(), outcome);
            }
            DnsAnswer[] links = outcome.Answers.Where(answer => answer.Type == DnsRecordType.CNAME && OwnedBy(answer, cursor, allowOwnerless: true)).ToArray();
            if (links.Length == 0) {
                break;
            }
            aliases.AddRange(links.Select(link => new DnsAnswer { Name = cursor, Type = DnsRecordType.CNAME, TTL = link.TTL, DataRaw = link.DataRaw }));
            cursor = Normalize(links[0].Data ?? links[0].DataRaw);
        }
        return (aliases.ToArray(), null);
    }

    private HostDnsStateResult Classify(string host, QueryOutcome a, QueryOutcome aaaa) {
        var errors = new List<string>();
        foreach (QueryOutcome outcome in new[] { a, aaaa }) {
            if (outcome.Error != null && !errors.Contains(outcome.Error)) {
                errors.Add(outcome.Error);
            }
        }

        // Both answers should carry the same alias chain. The A answer leads when it completed; an AAAA answer
        // whose chain differs is reported and does not contribute addresses for a target it does not share.
        QueryOutcome primary = Completed(a) || !Completed(aaaa) ? a : aaaa;
        QueryOutcome secondary = ReferenceEquals(primary, a) ? aaaa : a;
        ChainWalk chain = WalkChain(host, primary.Answers, errors);
        ChainWalk? secondaryChain = Completed(secondary) ? WalkChain(host, secondary.Answers, null) : null;
        bool secondaryAgrees = secondaryChain == null || chain.Targets.SequenceEqual(secondaryChain.Targets, StringComparer.OrdinalIgnoreCase);
        if (!secondaryAgrees) {
            errors.Add($"The A and AAAA answers disagree on the CNAME chain; only the {primary.RecordType} chain is reported.");
        }
        bool loop = chain.Loop || secondaryAgrees && secondaryChain?.Loop == true;
        bool tooLong = chain.TooLong || secondaryAgrees && secondaryChain?.TooLong == true;
        bool ambiguous = chain.Ambiguous || secondaryAgrees && secondaryChain?.Ambiguous == true;

        var addresses = new List<HostDnsAddress>();
        if (!loop && !tooLong && !ambiguous) {
            foreach (QueryOutcome outcome in new[] { a, aaaa }) {
                if (outcome.Kind != OutcomeKind.Answered || ReferenceEquals(outcome, secondary) && !secondaryAgrees) {
                    continue;
                }
                foreach (DnsAnswer answer in outcome.Answers) {
                    if (answer.Type != outcome.RecordType || !OwnedBy(answer, chain.FinalTarget, allowOwnerless: true)) {
                        continue;
                    }
                    string value = (answer.Data ?? answer.DataRaw ?? string.Empty).Trim();
                    if (IPAddress.TryParse(value, out IPAddress? parsed) && parsed != null &&
                        addresses.All(existing => existing.Address != Canonical(parsed))) {
                        addresses.Add(CreateAddress(parsed, outcome.RecordType, answer.TTL));
                    }
                }
            }
        }

        int? ttl = MinTtl(chain.Ttl, addresses.Count > 0 ? addresses.Min(address => address.Ttl) : null);
        if (secondaryAgrees) {
            ttl = MinTtl(ttl, secondaryChain?.Ttl);
        }
        // Negative evidence counts only when it belongs to the reported chain.
        bool aNx = a.Kind == OutcomeKind.NxDomain && (ReferenceEquals(a, primary) || secondaryAgrees);
        bool aaaaNx = aaaa.Kind == OutcomeKind.NxDomain && (ReferenceEquals(aaaa, primary) || secondaryAgrees);
        string finalTarget = chain.FinalTarget;
        string? platform = chain.Targets.Count > 0 ? MatchPlatform(finalTarget) : null;

        HostDnsState state;
        DnsResponseCode? code;
        if (tooLong || ambiguous) {

            state = HostDnsState.Unknown;
            code = primary.Response?.Status;
        } else if (addresses.Count > 0) {
            int internalCount = addresses.Count(address => address.IsInternal);
            state = internalCount == 0 ? HostDnsState.Resolves
                : internalCount == addresses.Count ? HostDnsState.ResolvesInternalOnly
                : HostDnsState.ResolvesMixed;
            code = DnsResponseCode.NoError;
        } else if (aNx || aaaaNx) {
            state = chain.Targets.Count > 0 ? HostDnsState.DanglingCname : HostDnsState.NxDomain;
            code = DnsResponseCode.NXDomain;
            ttl = MinTtl(ttl, MinTtl(aNx ? NegativeTtl(a.Response) : null, aaaaNx ? NegativeTtl(aaaa.Response) : null));
        } else if (a.Kind == OutcomeKind.Answered && aaaa.Kind == OutcomeKind.Answered && secondaryAgrees) {
            // A failure in either family takes precedence, so a loop is only reported when both families answered.
            state = HostDnsState.NoAddress;
            code = DnsResponseCode.NoError;
            ttl = MinTtl(ttl, MinTtl(NegativeTtl(a.Response), NegativeTtl(aaaa.Response)));
        } else if (a.Kind == OutcomeKind.Timeout || aaaa.Kind == OutcomeKind.Timeout) {
            state = HostDnsState.Timeout;
            code = null;
        } else if (a.Kind == OutcomeKind.ServerFailure || aaaa.Kind == OutcomeKind.ServerFailure) {
            state = HostDnsState.ServerFailure;
            DnsResponseCode? status = (a.Kind == OutcomeKind.ServerFailure ? a : aaaa).Response?.Status;
            code = status == null || status == DnsResponseCode.NoError ? DnsResponseCode.ServerFailure : status;
        } else {
            state = HostDnsState.Unknown;
            code = a.Response?.Status ?? aaaa.Response?.Status;
        }

        return new HostDnsStateResult {
            HostName = host,
            State = state,
            CnameChain = chain.Targets,
            FinalTarget = finalTarget,
            Addresses = addresses,
            ResponseCode = code,
            CnameLoopDetected = loop,
            CnameChainTooLong = tooLong,
            PlatformSuffix = platform,
            TtlSeconds = ttl,
            ObservedAtUtc = DateTimeOffset.UtcNow,
            Errors = errors
        };
    }

    private static bool Completed(QueryOutcome outcome) =>
        outcome.Kind == OutcomeKind.Answered || outcome.Kind == OutcomeKind.NxDomain;

    private ChainWalk WalkChain(string host, DnsAnswer[] answers, List<string>? errors) {
        var targets = new List<string>();
        var visited = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { host };
        string cursor = host;
        bool loop = false;
        bool tooLong = false;
        bool ambiguous = false;
        int? ttl = null;

        while (true) {
            DnsAnswer[] links = answers
                .Where(answer => answer.Type == DnsRecordType.CNAME && OwnedBy(answer, cursor, allowOwnerless: targets.Count == 0))
                .ToArray();
            string[] next = links
                .Select(answer => Normalize(answer.Data ?? answer.DataRaw))
                .Where(value => value.Length > 0)
                .Distinct(StringComparer.OrdinalIgnoreCase)
                .ToArray();
            if (next.Length == 0) {
                break;
            }
            if (next.Length > 1) {
                errors?.Add($"'{cursor}' has more than one CNAME target; the chain stops there.");
                ambiguous = true;
                break;
            }
            if (targets.Count == MaxCnameDepth) {
                tooLong = true;
                errors?.Add($"The CNAME chain is longer than {MaxCnameDepth} links.");
                break;
            }
            if (!visited.Add(next[0])) {
                loop = true;
                errors?.Add($"The CNAME chain loops back to '{next[0]}'.");
                break;
            }
            ttl = MinTtl(ttl, links.Min(answer => answer.TTL));
            targets.Add(next[0]);
            cursor = next[0];
        }

        return new ChainWalk(targets, cursor, loop, tooLong, ambiguous, ttl);
    }

    private async Task<QueryOutcome> QueryAsync(string host, DnsRecordType recordType, CancellationToken cancellationToken) {
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        deadline.CancelAfter(QueryTimeout);
        DnsResponse response;
        try {
            response = await DnsConfiguration.QueryDNSResponse(host, recordType, cancellationToken: deadline.Token)
                .ConfigureAwait(false);
        } catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested) {
            return new QueryOutcome(recordType, null, OutcomeKind.Timeout,
                $"{recordType} query timed out after {QueryTimeout.TotalSeconds.ToString(CultureInfo.InvariantCulture)}s.");
        } catch (DnsQueryException ex) when (ex.ErrorCode == DnsQueryErrorCode.Timeout) {
            return new QueryOutcome(recordType, ex.Response, OutcomeKind.Timeout, $"{recordType} query timed out: {ex.Message}");
        } catch (DnsQueryException ex) when (ex.ErrorCode == DnsQueryErrorCode.ServFail) {
            return new QueryOutcome(recordType, ex.Response, OutcomeKind.ServerFailure, $"{recordType} query failed: {ex.Message}");
        } catch (Exception ex) when (ex is not OperationCanceledException) {
            return new QueryOutcome(recordType, null, OutcomeKind.Failed, $"{recordType} query failed: {ex.Message}");
        }

        if (response == null) {
            return new QueryOutcome(recordType, null, OutcomeKind.Failed, $"{recordType} query returned no response.");
        }
        if (response.ErrorCode == DnsQueryErrorCode.Timeout) {
            return new QueryOutcome(recordType, response, OutcomeKind.Timeout, Describe(recordType, response, "timed out"));
        }
        switch (response.Status) {
            case DnsResponseCode.NXDomain:
                return new QueryOutcome(recordType, response, OutcomeKind.NxDomain, null);
            case DnsResponseCode.ServerFailure:
            case DnsResponseCode.Refused:
                return new QueryOutcome(recordType, response, OutcomeKind.ServerFailure, Describe(recordType, response, $"returned {response.Status}"));
            case DnsResponseCode.NoError:
                if (response.ErrorCode == DnsQueryErrorCode.ServFail) {
                    return new QueryOutcome(recordType, response, OutcomeKind.ServerFailure, Describe(recordType, response, "failed"));
                }
                if (response.ErrorCode != DnsQueryErrorCode.None || !string.IsNullOrEmpty(response.Error)) {
                    return new QueryOutcome(recordType, response, OutcomeKind.Failed, Describe(recordType, response, "failed"));
                }
                return new QueryOutcome(recordType, response, OutcomeKind.Answered, null);
            default:
                return new QueryOutcome(recordType, response, OutcomeKind.Failed, Describe(recordType, response, $"returned {response.Status}"));
        }
    }

    private string? MatchPlatform(string target) => PlatformSuffixes == null
        ? TakeoverCnameAnalysis.MatchProviderSuffix(target)
        : TakeoverCnameAnalysis.MatchSuffix(target, PlatformSuffixes);

    private static HostDnsAddress CreateAddress(IPAddress address, DnsRecordType recordType, int ttl) {
        IpAddressVisibility visibility = IpAddressClassifier.Classify(address);
        return new HostDnsAddress {
            Address = Canonical(address),
            RecordType = recordType,
            Visibility = visibility,
            IsInternal = IpAddressClassifier.IsInternal(visibility),
            Ttl = ttl
        };
    }

    private static string Canonical(IPAddress address) =>
        (address.IsIPv4MappedToIPv6 ? address.MapToIPv4() : address).ToString();

    /// <summary>Negative-caching TTL from the SOA record in the authority section (RFC 2308): min(SOA TTL, SOA MINIMUM).</summary>
    private static int? NegativeTtl(DnsResponse? response) {
        DnsAnswer[] soaRecords = (response?.Authorities ?? Array.Empty<DnsAnswer>())
            .Where(answer => answer.Type == DnsRecordType.SOA)
            .Take(1)
            .ToArray();
        if (soaRecords.Length == 0) {
            return null;
        }
        DnsAnswer soa = soaRecords[0];
        string[] fields = (soa.Data ?? soa.DataRaw ?? string.Empty)
            .Split(new[] { ' ', '\t' }, StringSplitOptions.RemoveEmptyEntries);
        if (fields.Length >= 7 && int.TryParse(fields[fields.Length - 1], NumberStyles.Integer, CultureInfo.InvariantCulture, out int minimum)) {
            return Math.Min(soa.TTL, minimum);
        }
        return soa.TTL;
    }

    private static int? MinTtl(int? left, int? right) =>
        left == null ? right : right == null ? left : Math.Min(left.Value, right.Value);

    private static bool OwnedBy(DnsAnswer answer, string owner, bool allowOwnerless) {
        // Deterministic resolvers may omit owner names. An ownerless alias can only be the first link, and
        // ownerless addresses are taken to belong to the end of the chain.
        string name = Normalize(answer.Name);
        return name.Length == 0 ? allowOwnerless : name.Equals(owner, StringComparison.OrdinalIgnoreCase);
    }

    private static bool IsValidHostName(string host) =>
        host.Length > 0 && host.Length <= MaxHostNameLength && Uri.CheckHostName(host) == UriHostNameType.Dns;

    private static string Describe(DnsRecordType recordType, DnsResponse response, string what) =>
        string.IsNullOrEmpty(response.Error) ? $"{recordType} query {what}." : $"{recordType} query {what}: {response.Error}";

    /// <summary>Lowercase ASCII (IDNA) form without the root dot, which IDNA can produce from a Unicode full stop.</summary>
    private static string Normalize(string? value) =>
        DomainHelper.NormalizeForComparison(EndpointHostNormalizer.Normalize(value, lowercase: true)).TrimEnd('.').ToLowerInvariant();

    private enum OutcomeKind {
        Answered,
        NxDomain,
        ServerFailure,
        Timeout,
        Failed
    }

    private sealed class QueryOutcome {
        internal QueryOutcome(DnsRecordType recordType, DnsResponse? response, OutcomeKind kind, string? error) {
            RecordType = recordType;
            Response = response;
            Kind = kind;
            Error = error;
            Answers = response?.Answers ?? Array.Empty<DnsAnswer>();
        }

        /// <summary>The same outcome with aliases that the answer left out.</summary>
        internal QueryOutcome With(DnsAnswer[] aliases) => aliases.Length == 0 ? this
            : new QueryOutcome(RecordType, Response, Kind, Error) { Answers = aliases.Concat(Answers).ToArray() };

        internal DnsRecordType RecordType { get; }
        internal DnsResponse? Response { get; }
        internal DnsAnswer[] Answers { get; private set; }
        internal OutcomeKind Kind { get; }
        internal string? Error { get; }
    }

    private sealed class ChainWalk {
        internal ChainWalk(List<string> targets, string finalTarget, bool loop, bool tooLong, bool ambiguous, int? ttl) {
            Targets = targets;
            FinalTarget = finalTarget;
            Loop = loop;
            TooLong = tooLong;
            Ambiguous = ambiguous;
            Ttl = ttl;
        }

        internal List<string> Targets { get; }
        internal string FinalTarget { get; }
        internal bool Loop { get; }
        internal bool TooLong { get; }
        internal bool Ambiguous { get; }
        internal int? Ttl { get; }
    }
}
