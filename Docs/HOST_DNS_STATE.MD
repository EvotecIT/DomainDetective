# Host DNS state

`HostDnsStateResolver` (namespace `DomainDetective.Network`) gives each host name a short DNS state that can be
stored and explained. Internationalized names are looked up and reported in their ASCII (punycode) form. It is meant for inventories that already know many names, for example from certificates or
probing, and need to tell apart "the name is gone", "it only points at an internal network" and "it is an alias for
something that no longer exists" without running a full domain health check.

Each name costs one A and one AAAA query. When the answers do not contain the CNAME records, a name without its own
address costs one more query and an alias one more for each link. Use a recursive resolver that follows aliases (the
default system resolver and the public DoH providers do).

## States

| State | Code | Meaning |
| --- | --- | --- |
| `Resolves` | `resolves` | Every returned address is public. |
| `ResolvesInternalOnly` | `resolves-internal-only` | Every returned address is internal (see below). |
| `ResolvesMixed` | `resolves-mixed` | Both public and internal addresses were returned. |
| `NxDomain` | `nxdomain` | The name does not exist, and it is not an alias. |
| `NoAddress` | `no-address` | The name exists (NOERROR) but has no A or AAAA records. Both families must have answered. This includes a CNAME to an existing name without addresses, and a CNAME loop. |
| `DanglingCname` | `dangling-cname` | The name is a CNAME, and the last target in the chain does not exist (NXDOMAIN). |
| `ServerFailure` | `server-failure` | The resolver answered SERVFAIL or REFUSED. |
| `Timeout` | `timeout` | No answer arrived within `QueryTimeout`. |
| `Unknown` | `unknown` | Not a valid host name (for example a wildcard), a CNAME chain longer than `MaxCnameDepth`, a name with more than one CNAME target, or an unexpected lookup error. |

Store the code (`HostDnsStateResult.StateCode` or `HostDnsStateCodes.GetCode`), not the enum number.
`HostDnsStateCodes.TryParse` reads a stored code back. `HostDnsStateCodes.GetDescription` returns a short neutral
sentence; the wording shown to people belongs to the consuming application.

When one family answers and the other fails, any returned addresses still decide the state and the failure is listed
in `Errors`. NXDOMAIN in either family is conclusive and wins over a failure in the other one. An empty NOERROR answer,
or a CNAME loop, next to a failure is reported as the failure, not as `NoAddress`. If the A and AAAA answers disagree
on the CNAME chain, the A chain is reported, the AAAA answer contributes neither addresses nor NXDOMAIN evidence, and
the disagreement is listed in `Errors`. When the remaining evidence cannot decide, the state is `Unknown`.

## Internal addresses

Address scope comes from `IpAddressClassifier`. `IpAddressClassifier.IsInternal` counts these as internal:
private IPv4 (10/8, 172.16/12, 192.168/16), loopback, link-local (169.254/16, fe80::/10), shared address space used
for carrier-grade NAT (100.64/10), IPv6 unique-local (fc00::/7), multicast and reserved space (including 0.0.0.0/8).

Documentation ranges (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24, 2001:db8::/32) are not internal: no network
uses them. A name that returns them is reported as resolving, and each `HostDnsAddress.Visibility` still says
`Documentation`.

## Result

`HostDnsStateResult` carries the evidence behind the state:

- `CnameChain` and `FinalTarget`: the aliases followed, in order, and the last name.
- `Addresses`: each address with its record type, `Visibility`, `IsInternal` and TTL.
- `ResponseCode`: the DNS response code that decided the state (null after a timeout).
- `CnameLoopDetected` and `CnameChainTooLong`.
- `PlatformSuffix` and `PossibleTakeover`: see below.
- `TtlSeconds`: the smallest TTL among returned records, or the negative-caching TTL from the SOA record for NXDOMAIN
  and no-data answers. Useful for deciding when to check again.
- `ObservedAtUtc` and `Errors`.

## Platform suffixes and takeover leads

When a name is an alias, `PlatformSuffix` names the hosting or SaaS suffix that contains the final target, using the
takeover provider list in `Data/takeover.json` (the same list `TakeoverCnameAnalysis` and `DnsCnameTargetDetector`
use). Set `PlatformSuffixes` to use a different list.

`PossibleTakeover` is true only for a `DanglingCname` whose target sits under one of those suffixes. Some platforms
let anyone claim an unused name, so this is a lead to verify with the platform, not a confirmed finding.

## Usage

```csharp
using DomainDetective.Network;

var resolver = new HostDnsStateResolver {
    MaxConcurrency = 32,
    QueryTimeout = TimeSpan.FromSeconds(3)
};

IReadOnlyList<HostDnsStateResult> results = await resolver.ResolveManyAsync(hostNames, cancellationToken);
foreach (HostDnsStateResult result in results) {
    Console.WriteLine($"{result.HostName}: {result.StateCode} {string.Join(" -> ", result.CnameChain)}");
}
```

`ResolveManyAsync` keeps the input order, resolves at most `MaxConcurrency` names at a time (each with its A and AAAA
queries together) and reports invalid names as `Unknown` in place instead of failing the batch. `ResolveAsync`
classifies one name. Resolver choice, caching and transport settings come from `DnsConfiguration`. Tests can set
`DnsConfiguration.QueryDnsResponseOverride` to return fixed responses, including NXDOMAIN and SERVFAIL.
