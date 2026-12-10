# DNS Resolvers

## What this check does

`DNSRESOLVERS` asks a set of recursive resolvers about the domain and reports what users of each resolver would see. It is opt-in, so it doesn't run with the default checks.

For each resolver and record type it records the response code, the answers, whether the resolver set the AD (Authenticated Data) bit, any Extended DNS Errors (RFC 8914) by code and name, the transport used and how long the reply took.

Each reply is judged in this order:

| Finding | Severity | When |
| --- | --- | --- |
| `DNSRESOLVERS.Reply.Missing` | Warning | The resolver did not reply. |
| `DNSRESOLVERS.Reply.Truncated` | Warning | The reply stayed truncated after the TCP retry. |
| `DNSRESOLVERS.Policy.Blocked` | Error | Extended DNS Error 15–18: blocked, censored, filtered or prohibited. |
| `DNSRESOLVERS.Dnssec.Failed` | Error | Extended DNS Error 5–12 or 25: DNSSEC validation failed. |
| `DNSRESOLVERS.Name.Missing` | Error | NXDOMAIN for a name that should exist. |
| `DNSRESOLVERS.Name.StillResolves` | Warning | An answer for a name that should be gone. |
| `DNSRESOLVERS.Reply.Failed` | Error | Any other unexpected response code, such as SERVFAIL or REFUSED. |
| `DNSRESOLVERS.Dnssec.NotAuthenticated` | Warning | AD is required, but the resolver did not set it. |
| `DNSRESOLVERS.Answer.Stale` | Warning | Extended DNS Error 3 or 19: the resolver served a stale answer. |

A resolver with the same problem for several record types gets one finding, for example `Quad9 (9.9.9.9): Blocks the name (EDE 17 Filtered) (A, AAAA)`. When every reply is as expected, the check records a single passing finding.

Different answers from different resolvers are not a finding. CDNs and geo-routing return different addresses on purpose. The report keeps the note on why answers can differ as context.

## Controls

The implementation lives in `DomainDetective.DnsResolverAssessmentAnalysis` and runs through DnsClientX's resolver health workflow.

- `Resolvers` (default: `udp@1.1.1.1:53`, `udp@8.8.8.8:53`, `udp@9.9.9.9:53`). Any DnsClientX endpoint works, including `tls@host:853`, `https://host/dns-query` and `quic@host:853`. Known public resolvers are labelled with their provider name.
- `RecordTypes` (default: `A`, `AAAA`)
- `ExpectNameExists` (default: `true`). Set it to `false` to confirm a retired name is gone.
- `RequireAuthenticData` (default: `false`). Set it for DNSSEC-signed domains to warn when a resolver doesn't validate the answer.
- `TimeoutMilliseconds` (default: `3000`)
- `QueryOverride` (test and offline hook returning a `DnsClientX.ResolverQueryAttemptResult`)

```powershell
Test-DDDomainOverallHealth -DomainName example.com -HealthCheckType DNSRESOLVERS
```

```csharp
var health = new DomainHealthCheck();
health.DnsResolverAssessment.Resolvers = new[] { "udp@9.9.9.9:53", "https://dns.google/dns-query" };
health.DnsResolverAssessment.RequireAuthenticData = true;
await health.VerifyDnsResolversAsync("example.com");
```

## Output surfaces

- The assessment report shows the check under name servers, with resolver and reply counts and a "Resolver replies" table (resolver, type, result, problem, AD, Extended DNS Errors, transport, bytes, time and answers). The table is volatile evidence, so it doesn't count as drift between runs.
- JSON and the view model (`DnsResolverAssessmentInfo`) carry every reply as `DnsResolverReply`.

## Notes and limitations

- Results depend on where the check runs. A resolver's anycast instance, a firewall near the checker or local interception can change a reply.
- Public resolvers rate-limit. Keep the resolver list short when checking many domains.
