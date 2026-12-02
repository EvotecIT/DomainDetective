using DnsClientX;
using System;
using System.Collections.Generic;

namespace DomainDetective.Network;

/// <summary>DNS state of one host name, as seen through its A and AAAA answers.</summary>
/// <remarks>Persist <see cref="HostDnsStateCodes"/> values rather than the numeric enum value.</remarks>
public enum HostDnsState {
    /// <summary>The name could not be classified, for example because it is not a valid host name or the lookup failed unexpectedly.</summary>
    Unknown = 0,
    /// <summary>The name resolves and every returned address is public.</summary>
    Resolves = 1,
    /// <summary>The name resolves, but only to internal addresses (private, loopback, link-local, shared CGNAT, unique-local, multicast or reserved).</summary>
    ResolvesInternalOnly = 2,
    /// <summary>The name resolves to both public and internal addresses.</summary>
    ResolvesMixed = 3,
    /// <summary>The name does not exist (NXDOMAIN) and no CNAME was followed.</summary>
    NxDomain = 4,
    /// <summary>The name exists (NOERROR), but no A or AAAA records were returned, including a CNAME to an existing name without addresses or a CNAME loop.</summary>
    NoAddress = 5,
    /// <summary>The name is a CNAME whose final target does not exist (NXDOMAIN).</summary>
    DanglingCname = 6,
    /// <summary>The resolver answered with SERVFAIL or REFUSED.</summary>
    ServerFailure = 7,
    /// <summary>The lookup did not complete within the query timeout.</summary>
    Timeout = 8
}

/// <summary>Stable string codes and short neutral descriptions for <see cref="HostDnsState"/>.</summary>
public static class HostDnsStateCodes {
    /// <summary>Code for <see cref="HostDnsState.Unknown"/>.</summary>
    public const string Unknown = "unknown";
    /// <summary>Code for <see cref="HostDnsState.Resolves"/>.</summary>
    public const string Resolves = "resolves";
    /// <summary>Code for <see cref="HostDnsState.ResolvesInternalOnly"/>.</summary>
    public const string ResolvesInternalOnly = "resolves-internal-only";
    /// <summary>Code for <see cref="HostDnsState.ResolvesMixed"/>.</summary>
    public const string ResolvesMixed = "resolves-mixed";
    /// <summary>Code for <see cref="HostDnsState.NxDomain"/>.</summary>
    public const string NxDomain = "nxdomain";
    /// <summary>Code for <see cref="HostDnsState.NoAddress"/>.</summary>
    public const string NoAddress = "no-address";
    /// <summary>Code for <see cref="HostDnsState.DanglingCname"/>.</summary>
    public const string DanglingCname = "dangling-cname";
    /// <summary>Code for <see cref="HostDnsState.ServerFailure"/>.</summary>
    public const string ServerFailure = "server-failure";
    /// <summary>Code for <see cref="HostDnsState.Timeout"/>.</summary>
    public const string Timeout = "timeout";

    private static readonly Dictionary<string, HostDnsState> ByCode = new(StringComparer.OrdinalIgnoreCase) {
        [Unknown] = HostDnsState.Unknown,
        [Resolves] = HostDnsState.Resolves,
        [ResolvesInternalOnly] = HostDnsState.ResolvesInternalOnly,
        [ResolvesMixed] = HostDnsState.ResolvesMixed,
        [NxDomain] = HostDnsState.NxDomain,
        [NoAddress] = HostDnsState.NoAddress,
        [DanglingCname] = HostDnsState.DanglingCname,
        [ServerFailure] = HostDnsState.ServerFailure,
        [Timeout] = HostDnsState.Timeout
    };

    /// <summary>Returns the stable code for a state.</summary>
    public static string GetCode(HostDnsState state) => state switch {
        HostDnsState.Resolves => Resolves,
        HostDnsState.ResolvesInternalOnly => ResolvesInternalOnly,
        HostDnsState.ResolvesMixed => ResolvesMixed,
        HostDnsState.NxDomain => NxDomain,
        HostDnsState.NoAddress => NoAddress,
        HostDnsState.DanglingCname => DanglingCname,
        HostDnsState.ServerFailure => ServerFailure,
        HostDnsState.Timeout => Timeout,
        _ => Unknown
    };

    /// <summary>Parses a stored code. Matching ignores case.</summary>
    public static bool TryParse(string? code, out HostDnsState state) {
        if (code != null && ByCode.TryGetValue(code.Trim(), out state)) {
            return true;
        }
        state = HostDnsState.Unknown;
        return false;
    }

    /// <summary>Returns a short neutral description of a state. Consumers usually supply their own wording.</summary>
    public static string GetDescription(HostDnsState state) => state switch {
        HostDnsState.Resolves => "Resolves to public addresses.",
        HostDnsState.ResolvesInternalOnly => "Resolves only to internal addresses.",
        HostDnsState.ResolvesMixed => "Resolves to both public and internal addresses.",
        HostDnsState.NxDomain => "The name does not exist.",
        HostDnsState.NoAddress => "The name exists but has no A or AAAA records.",
        HostDnsState.DanglingCname => "The name is an alias for a target that does not exist.",
        HostDnsState.ServerFailure => "The resolver returned SERVFAIL or REFUSED.",
        HostDnsState.Timeout => "The lookup timed out.",
        _ => "The DNS state could not be determined."
    };
}

/// <summary>One address returned for a host name.</summary>
public sealed class HostDnsAddress {
    /// <summary>Address in canonical text form.</summary>
    public string Address { get; init; } = string.Empty;

    /// <summary>Record type that returned the address (<see cref="DnsRecordType.A"/> or <see cref="DnsRecordType.AAAA"/>).</summary>
    public DnsRecordType RecordType { get; init; }

    /// <summary>Routing scope from <see cref="IpAddressClassifier"/>.</summary>
    public IpAddressVisibility Visibility { get; init; }

    /// <summary>True when the address counts as internal for <see cref="HostDnsState.ResolvesInternalOnly"/>; see <see cref="IpAddressClassifier.IsInternal"/>.</summary>
    public bool IsInternal { get; init; }

    /// <summary>Record TTL in seconds.</summary>
    public int Ttl { get; init; }
}

/// <summary>DNS state of one host name and the evidence that decided it.</summary>
public sealed class HostDnsStateResult {
    /// <summary>Normalized host name that was looked up.</summary>
    public string HostName { get; init; } = string.Empty;

    /// <summary>Classified state.</summary>
    public HostDnsState State { get; init; }

    /// <summary>Stable code for <see cref="State"/>; see <see cref="HostDnsStateCodes"/>.</summary>
    public string StateCode => HostDnsStateCodes.GetCode(State);

    /// <summary>CNAME targets in the order they were followed. Empty when the name is not an alias.</summary>
    public IReadOnlyList<string> CnameChain { get; init; } = Array.Empty<string>();

    /// <summary>Last name in the CNAME chain, or <see cref="HostName"/> when there is no CNAME.</summary>
    public string FinalTarget { get; init; } = string.Empty;

    /// <summary>A and AAAA addresses of <see cref="FinalTarget"/>.</summary>
    public IReadOnlyList<HostDnsAddress> Addresses { get; init; } = Array.Empty<HostDnsAddress>();

    /// <summary>Response code that decided the state. Null when no response arrived, for example after a timeout.</summary>
    public DnsResponseCode? ResponseCode { get; init; }

    /// <summary>True when the CNAME chain returns to a name already seen.</summary>
    public bool CnameLoopDetected { get; init; }

    /// <summary>True when the CNAME chain is longer than the configured maximum; the chain is truncated at the limit.</summary>
    public bool CnameChainTooLong { get; init; }

    /// <summary>Hosting or SaaS platform suffix that contains <see cref="FinalTarget"/>, when a CNAME points at one.</summary>
    public string? PlatformSuffix { get; init; }

    /// <summary>
    /// True for a dangling CNAME whose target sits under a known platform suffix. The target might be claimable by
    /// someone else, so this is a lead to verify, not a confirmed takeover.
    /// </summary>
    public bool PossibleTakeover => State == HostDnsState.DanglingCname && PlatformSuffix != null;

    /// <summary>
    /// Smallest TTL in seconds among the returned records, or the negative-caching TTL from the SOA record for
    /// NXDOMAIN and no-data answers. Null when the resolver supplied neither.
    /// </summary>
    public int? TtlSeconds { get; init; }

    /// <summary>Time at which the lookup completed.</summary>
    public DateTimeOffset ObservedAtUtc { get; init; }

    /// <summary>Lookup errors and notes that explain an incomplete or unusual answer.</summary>
    public IReadOnlyList<string> Errors { get; init; } = Array.Empty<string>();
}
