# DNS Propagation (Multi-Resolver)

The DNS propagation check compares DNS answers across a bounded set of public resolvers to understand global visibility and inconsistency for a given record type (A/AAAA/NS/MX/TXT, etc.).

## What it does

- Queries multiple resolvers for a domain + record type.
- Normalizes and groups responses into distinct “answer sets”.
- Produces rollups (answer sets, countries, resolvers) and findings when:
  - all queries fail,
  - some resolvers do not answer (timeout, SERVFAIL, REFUSED),
  - multiple distinct answer sets are observed.
- Shows how many servers answered. A server that says there is no such record has answered; a timeout or SERVFAIL has not, and its reason is kept.

## Which servers are asked

By default the check asks 38 well-known public resolvers in 10 countries (`Data/DNS/DefaultDNS.json`), at most 32 at a time. The full built-in list (`Data/DNS/PublicDNS.json`) has about 9,400 addresses, most of which no longer answer. It is used when you filter by country or location, and with `Test-DDDnsPropagation -AllServers`, `ddcli DnsPropagation --all-servers` or `DnsPropagationMaxServers = 0`.

## How to run

### PowerShell

```powershell
# Run propagation in the overall health workflow (uses DomainHealthCheck settings for server cap/parallelism)
Test-DDDomainOverallHealth -DomainName "example.com" -HealthCheckType DNSPROPAGATION -ExportFormat Html -ExportPath ".\\dns-prop.html"

# Run a single record type and return a view object (good for composition exports)
Test-DDDnsPropagation -DomainName "example.com" -RecordType A -AsView
```

### CLI

```bash
# Include DNS propagation in the report run (can be slow)
ddcli report example.com --dns-propagation
```

## Output surfaces

- HTML (Document profile): world map + rollups per record type.
- Word/PDF: per-record-type tables (summary, answer sets, country rollup, resolvers).
- Excel: per-record-type tables suitable for filtering and pivoting.

## Key knobs (DomainHealthCheck)

- `DnsPropagationRecordTypes` (default: `A`, `AAAA`)
- `DnsPropagationMaxServers` (default: `60`, which covers the whole default set; `0` asks the full list)
- `DnsPropagationMaxParallelism` (default: `20`)
- `DnsPropagationIncludeGeo` (default: `true`)
- `DnsPropagationMaxResultsToKeep` (default: `500`)

