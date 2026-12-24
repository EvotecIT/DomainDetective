## Unreleased

### Correct verdicts
- Domain availability reports "unknown" with a reason when no RDAP server is responsible for the top-level domain or the lookup fails (`IsConclusive`, `InconclusiveReason`), instead of "available"
- Failed DNS lookups are reported as failed checks instead of missing records. Direct calls such as `VerifyMX` now throw the public `DnsQueryFailureException`; overviews, reports and desired state keep the completed checks
- Email address validation reports "unknown" instead of "invalid" when the MX or fallback address lookup fails
- SPF records that use `redirect=` are no longer told to add `-all`, and records that end in PermError get the `SPF.Record.PermError` finding
- Trusted certificates stay valid when revocation cannot be checked (`RevocationStatusUnknown`); revoked certificates are invalid. The certificate inventory records the unknown status and lists it as a low risk reason
- Sitemap and agent readiness checks parse pages in linear time
- crt.sh timeouts and refused connections are transient again
- A zone transfer check that times out is reported as not verified instead of refused (`UnverifiedServers`, `TransferAllowed`)
- `IPNeighborResult.RPKIValid` is true only when RPKI confirms the origin; the new `RpkiState` tells invalid, uncovered and failed lookups apart
- MTA-STS wildcards such as `*.example.com` match exactly one label
- security.txt files may repeat fields such as `Contact`, and `Expires` is compared in UTC
- Permissions-Policy values such as `camera=()` are no longer reported as weak
- WHOIS dates such as `05.07.2035` are read with the day first
- Downloads of BIMI logos and certificates, MTA-STS policies, security.txt and robots.txt files are limited in size

### Assessment report
- Added `DomainAssessmentReport`, a format-independent model of a run: per domain, every check with outcome, score, findings, evidence, recommendations and narrative guidance, plus area scores and a grade
- Added `AssessmentHtmlReport`, a single offline HTML report on the HtmlForgeX report shell with a summary, "fix first" list ordered by security exposure, coverage matrix across domains and a section per domain; it is the only HTML layout of the CLI `report` command and `Export-DDSecurityReport` (the Document and Dashboard layouts are removed; `-HtmlProfile` values stay accepted and are obsolete)
- Moved the HTML report to HtmlForgeX 3: pages for the summary, every check and each domain, charts and tables that work on a phone, a complete printable copy, and files about half the size. `AssessmentHtmlReport.Build` now returns a `ReportPackage`, and `AssessmentHtmlOptions.LibraryMode` is gone because the file is always self-contained
- Curated sections for Microsoft 365 and Desired state; a failed SPF or DMARC lookup reads as Unknown instead of Missing record
- `Export-DDSecurityReport -ExportFormat Json` now writes the assessment model
- Added `Converters.ConvertChecks(healthCheck)` and `DomainHealthCheck.LastVerifiedChecks` so every renderer converts exactly the checks that ran; the CLI, `Test-DDDomainHealth` and the HTML report generator share it
- Added `HealthCheckMonitoring` (routine, slow, intrusive or not per domain) and `DomainAssessmentBuilder.Rescore` for monitoring tools
- Removed the unused `BasicDomainReport`, `SimpleDomainReport`, `SpfHtmlReport`, `DomainSecurityReport` and HTML section writers

### Fixes
- Assessments no longer leak between checks that run in parallel: each `AssessmentCollector` now records only events from its own execution flow (previously, for example, HTTP header warnings appeared under MX)
- Wildcard DNS results now name the analyzed domain, so they appear in reports

### Packaging and releases
- Build and publish the eight NuGet packages and PowerShell module with one three-part version in the `1.0.x` series
- Synchronize internal package references, module and CLI versions, and GitHub tags through the shared release pipeline
- Attach package and module artifacts to one GitHub release with generated release notes

### DNS reliability and shared ownership
- Centralized provider selection, concurrency, retries, response filtering, local DNSSEC validation, AXFR, and diagnostic wire queries on DnsClientX 2.0
- Removed DomainDetective's duplicate multi-resolver, DNSSEC cryptography, and production UDP/TCP DNS implementations
- Preserved full response metadata when filtering records and propagated cancellation through DNS operations
- Stopped treating recursive-resolver fallback data as authoritative-server evidence in DNS health checks
- Stopped combining AD claims from unrelated resolvers or treating a signed parent as proof for a private/unsigned child; DNSSEC summaries now use DnsClientX's local validation status
- Reuse and safely dispose shared resolver clients, including operation-scoped DNSSEC resolvers and concurrent configuration replacement without terminating in-flight queries
- Keep standalone DNSSEC validation on the system or caller-configured resolver instead of silently sending names to an implicit public fallback list
- Added IPv6-aware authoritative probes, bounded shared concurrency, RFC-hardened AXFR validation, and reusable CHAOS/EDNS diagnostic queries
- Corrected browser DoH response-code mapping for DnsClientX extended RCODEs and moved website tests to the supported, non-vulnerable bUnit package
- `MultiResolverStrategy` now comes directly from the DnsClientX namespace; `SequentialAll` is renamed to `SequentialFallback`

## 1.0.0

### What's Changed
- Initial release of Domain Detective
- Includes CLI and PowerShell module
- Supports checks for SPF, DMARC, DKIM, CAA, NS, SOA, DNSSEC and DANE/TLSA records

## 1.0.1

### What's Changed
- Enabled trimming on CLI and example projects with partial mode to align with .NET 8 NativeAOT guidance

## 1.0.2

### What's Changed
- Added TTL analysis for common DNS record types
- New `Test-DnsTtl` PowerShell cmdlet

## 1.0.3

### What's Changed
- DNSSEC validation now walks the delegation chain and checks DS records
- DNSSEC analysis summarizes any mismatches for each chain element

## 1.0.4

### What's Changed
- SOA analysis now validates serial number format and suggests using `YYYYMMDDnn`
  when an invalid pattern is detected

## 1.0.5

### What's Changed
- Evaluate Strict-Transport-Security header for preload readiness
- Added property to report if the `preload` token is present
- Added tests for headers from hstspreload.org
