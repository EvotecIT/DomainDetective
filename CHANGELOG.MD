## Unreleased

### Reports
- The HTML report opens with a plain verdict, such as "Protected against spoofed mail, 6 things to fix", and says so when checks did not finish or a domain does not exist
- Common findings are titled with what to do, such as "Turn off old TLS versions", in the HTML, Word, Excel, Markdown and console reports. The HTML report lists small or optional items under "When you have time"
- A report on one domain has a card each for mail, DNS, web, security and reputation, with every check and its result
- HTML reports carry the DomainDetective logo and colors. Set your own with `Brand`, `LogoPath` and `Accent` in `AssessmentHtmlOptions`
- **Changed:** `AssessmentHtmlOptions.FixFirstCount` is 6 by default instead of 3
- **Breaking:** `AssessmentWordOptions.PageSize` is a `WordPaperSize`, because OfficeIMO 4 renamed `WordPageSize`

### Correct verdicts
- MX checks finish for Microsoft 365 domains, whose name servers reject the query that looks for an alias, and on networks without IPv6
- DNS lookups use DnsClientX 2.4.2. The DANE check ran out of time for many Microsoft 365 domains, because their mail servers do not answer a query that DNSSEC validation sent first. Resolvers that return an error for the TLSA query still leave it unfinished
- Domains that do not use mail no longer get warnings about missing MX, MTA-STS, TLS-RPT and mail DANE records, and DKIM records with an empty key are shown as revoked. This needs complete evidence that nothing contradicts
- Each check is counted once, so the totals add up
- "What to fix first" puts old TLS versions before the notice about P-256 certificate authority keys, and a visible name server version last
- Look-alike domains in use are one finding, and problems with their own websites no longer count against the checked domain
- `sp` and `np` in the DMARC record of a subdomain are ignored, as receivers do (`SubdomainPolicyApplies`)
- Scores change for some domains, because checks that did not finish or do not apply are judged differently

## 1.0.1

### Command line
- The command line installs with `dotnet tool install -g DomainDetective.CLI`, and as a zip with .NET included for Windows, Linux and macOS (x64 and Arm64). The command is `domaindetective`

### Correct verdicts
- DNS lookups use DnsClientX 2.4.1. On Windows computers with WSL, Hyper-V or another adapter without its own DNS server, lookups through the system resolver timed out, which made scans take minutes and could leave checks without an answer
- The HSTS preload list is built into the library. The PowerShell module and other hosts that start from another folder did not find it, so they reported every website as not preloaded. A `hsts_preload.json.gz` next to the application is still used instead

## 1.0.0

The first public release. The entries below describe changes made during development.

### Supported runtimes
- **Breaking:** .NET 8 and PowerShell 7.4 are no longer supported. Use .NET 10 and PowerShell 7.6 or later. .NET Framework 4.7.2 and Windows PowerShell 5.1 on Windows stay.

### Correct verdicts
- SPF records that let almost any server send are errors (`SPF.Policy.Open`, `SpfAnalysis.OpenPolicyReason`): `+all`, `all` and address ranges that cover half of the IPv4 or public IPv6 addresses, also inside included records. They got the same warning as `~all`, or praise when they ended in `-all`. Ranges of 33 million IPv4 addresses or more get a warning (`SPF.Range.Broad`)
- **Changed:** a DMARC policy that only monitors (`p=none`, or `p=quarantine` with `t=y`) is a warning instead of information, and says when no reports are collected either
- DMARC records that protect the domain but not its subdomains (`sp=none`, `np=none`) get a warning (`DMARC.SubdomainPolicy.None`)
- Websites that do not send their intermediate certificate get a warning (`CERTHTTP.Chain.MissingIntermediate`, `CertificateAnalysis.MissingIntermediate`), at most grade B, and no longer count as a complete chain in the certificate monitor. This needs a server that accepts TLS 1.2; TLS 1.3 hides the certificates
- CAA records with unknown validation methods, an account address that is not a URI or a report address that is not a `mailto:`, `https:` or `http:` URL get a warning. Such report addresses are no longer listed in `ReportViolationEmail`
- DNSSEC is checked for top-level domains and other public suffixes such as `nl` and `co.uk`. They were skipped without a message
- Domain availability reports "unknown" with a reason when no RDAP server is responsible for the top-level domain or the lookup fails (`IsConclusive`, `InconclusiveReason`), instead of "available"
- Failed DNS lookups are reported as failed checks instead of missing records. Direct calls such as `VerifyMX` now throw the public `DnsQueryFailureException`; overviews, reports and desired state keep the completed checks
- Email address validation reports "unknown" instead of "invalid" when the MX or fallback address lookup fails
- SPF records that use `redirect=` are no longer told to add `-all`, and records that end in PermError get the `SPF.Record.PermError` finding
- Trusted certificates stay valid when revocation cannot be checked (`RevocationStatusUnknown`); revoked certificates are invalid. The certificate inventory records the unknown status and lists it as a low risk reason
- Sitemap and agent readiness checks parse pages in linear time
- crt.sh timeouts and refused connections are transient again
- `VerifyOpenRelay` keeps the result of every mail host in `ServerResults`. Only the last host was kept, so summaries missed an open relay on an earlier one
- Repeating the open relay, open resolver, SMTP banner, SMTP AUTH or mail latency check no longer shows server results of the previous domain when the new domain is a public suffix or its lookup fails
- A zone transfer check that times out is reported as not verified instead of refused (`UnverifiedServers`, `TransferAllowed`)
- `IPNeighborResult.RPKIValid` is true only when RPKI confirms the origin; the new `RpkiState` tells invalid, uncovered and failed lookups apart
- MTA-STS wildcards such as `*.example.com` match exactly one label
- security.txt files may repeat fields such as `Contact`, and `Expires` is compared in UTC
- Permissions-Policy values such as `camera=()` are no longer reported as weak
- WHOIS dates such as `05.07.2035` are read with the day first
- Downloads of BIMI logos and certificates, MTA-STS policies, security.txt and robots.txt files are limited in size
- Repeating a check on the same object reports only the findings of the latest run. Earlier warnings and errors used to stay in `Assessments` for about 30 checks, such as CAA, SOA, MX, TLS-RPT and open relay. Views and `FilterAnalyses` snapshots taken earlier keep theirs
- A failed WHOIS query is recorded in `Assessments`, and security.txt fields no longer carry over from an earlier file
- DNS propagation gives each server two seconds instead of 53 milliseconds, keeps the reason when one does not answer (`Status`, `Error`) and says how many answered. "No such record" counts as an answer
- **Changed:** DNS propagation asks 38 well-known public resolvers in 10 countries by default, at most 32 at a time, and stops promptly when canceled. The full list of about 9,400 servers, most of which no longer answer, is available with `--all-servers`, `-AllServers`, `LoadBuiltinServers` or `DnsPropagationMaxServers = 0`. `Start-DDDnsPropagationMonitor` reads your own server list only from `-ServersFile`, no longer from `Data/DNS/PublicDNS.json` in the module folder
- The DANE check works for domains with Microsoft 365 mail hosts. Their servers reject the query that looks for an alias, which was reported as a failed check
- Mail hosts that answer with rotating addresses, such as Microsoft 365, no longer get the warning that name servers disagree
- 256-bit elliptic curve keys are no longer reported as weak in the certificate inventory and certificate transparency data; keys on smaller curves, such as P-224, are reported as weak everywhere
- Missing OCSP stapling is a warning only when the certificate names an OCSP responder
- Guessed DKIM selectors are found when the key has no `v=DKIM1` tag, and wildcard TXT records are no longer taken for DKIM keys. The DKIM tool on the website no longer shows valid keys as failed
- BIMI and contact records behind a CNAME are read without the alias text
- The SPF macro `%{i}` writes IPv6 addresses as dot-separated nibbles, as RFC 7208 requires
- CAA records with reserved flag bits keep their issuer; the warning about the bits stays
- A mail server that cannot be reached on port 25 is reported as not checked instead of as missing STARTTLS (`MTASTS.MX.TLS.NotVerified`)
- DANE no longer calls TLS weak because of a private issuer, name or date that the TLSA usage does not depend on
- 39 DNS block lists that no longer exist are disabled. `Scripts/Test-DnsblZones.ps1` finds such lists
- The website scan finds titles, meta tags, links and structured data whatever the order and quoting of their attributes
- The website scan follows the longest matching robots.txt rule, so `Disallow: /shop/cart` works next to `Allow: /shop`
- A new WHOIS query on the same object no longer keeps the registrar, dates and name servers of the previous domain
- **Changed:** a domain that does not exist gets no grade. Reports say so (`DomainHealthCheck.DomainExists`, `DomainAssessment.NotFound`). It could get an A with 100 points, because checks without anything to test counted as passed. Such checks, for example STARTTLS for a domain without mail hosts, are now shown without a score
- Reports show a registration that expires soon, is on hold or has expired as something to act on. They said "Nothing needs attention"
- `report` checks the website certificate
- Microsoft 365 is detected only for domains that Microsoft hosts. Its sign-in service answers for every domain, so sites such as wikipedia.org were called tenants. The warning about user enumeration is gone, because the answer it relied on is the same for every name
- Web checks name themselves in `User-Agent`; many sites refuse requests without one. A refused request (such as HTTP 403) gets no grade, another error status is reported (`HTTP.StatusCode.NotSuccessful`), and neither reports the headers of the error page as those of the site
- Replies of DNS block lists are read as their operators define them. Hostkarma's "do not block" and "yellow" replies, Spamhaus and URIBL refusals and answers outside 127.0.0.0/8 are no longer listings. `dbl.spamhaus.org` is asked about domains only
- **Changed:** the VirusTotal risk score counts the engines that call a domain malicious. It was the community reputation, where a high number is good; that number is now in `Reputation`. A listing by any other service is an error (`THREAT.Listed`), and "no listings" is reported only when a service answered
- The WHOIS servers of 80 top-level domains are current again, such as `.co`, `.se`, `.sg`, `.to` and `.in`, and other ones are looked up at IANA first. Registrar, dates and name servers are read for `.pl`, `.eu`, `.nl`, `.fi`, `.ee`, `.cz` and similar replies. An expired registration is an error, and a registry without a WHOIS service is reported as that
- RDAP answers with name server addresses in an unexpected form no longer discard the whole answer
- BIMI certificates are checked against the roots of the mark certificate authorities, with their issuers from the file. Genuine ones were called untrusted. Certificates for another domain, expired ones and ordinary ones get a warning that says why (`BIMI.VMC.Rejected`, `VmcProblems`)
- TXT records that have nothing to do with BIMI are not taken for a BIMI record, more than one BIMI record is a warning, and a domain that declines to publish a logo is not told that its location is invalid
- DMARC values such as `p=Reject` are read regardless of case. They counted as no policy
- Mail servers that send a greeting of several lines are read correctly by the STARTTLS, SMTP AUTH, banner, open relay, recipient and TLS checks
- SPF host evaluation handles IPv4-mapped IPv6 addresses, counts lookups of `%{p}` correctly, uses at most ten PTR names and treats a failed PTR lookup as no match. Includes with macros are no longer looked up literally, and modifiers after `all` are allowed
- MTA-STS records with a repeated field stay valid and the first value counts. `id` and `max_age` are checked against their limits. A mail host whose TLS connection failed (`MTASTS.MX.TlsFailed`) or whose certificate is not trusted (`MTASTS.MX.CertificateInvalid`) is no longer described as weak TLS
- Reverse DNS says when the forward lookup failed (`ForwardLookupFailed`) instead of reporting a mismatch
- MX records no longer get a warning about their order, and a null MX is information
- DANE accepts hash data split into groups and recommends `3 1 1`, `2 0 1` and `2 1 1`, for mail and HTTPS
- BIMI falls back to the record of the organizational domain (`BimiAnalysis.RecordDomain`)
- `dmarc=none` in message headers is not a DMARC failure
- Advice for a mail provider is based only on checks that completed
- Name servers are not reported as unreachable over IPv6 when the computer running the check has no IPv6 connection. Different apex records are a warning only when the zone serial numbers differ too
- HSTS headers with quoted, very large, repeated or missing `max-age` are read as browsers do; one that browsers ignore is reported (`HTTP.HSTS.Invalid`). Each Content-Security-Policy is judged on its own, including nonces and hashes
- Websites that set a cookie and redirect to the same address are followed
- A website's certificate is still checked when only the page it redirects to fails
- **Changed:** a proxy that cannot be used is a failure. Requests went out directly instead
- security.txt downloads that time out are reported (`SECURITYTXT.Download.Timeout`), and an `Expires` more than a year ahead is a warning, not an invalid file
- robots.txt groups with several user agents apply to all of them, and only rules for known AI bots count as AI rules. Agent readiness follows redirects of the main page and does not take a start page served for every address for a robots.txt or API file
- **Changed:** URLhaus requires a key now. Set it with `UrlHausAuthKey` or `-UrlHausAuthKey`; without one URLhaus is not asked
- IP WHOIS reads IPv6 ranges, and WHOIS tries the system resolver when the chosen DNS server fails

### Monitoring
- Monitors keep running when a check or a notification fails. One failed lookup or webhook used to end the DNS propagation, BGP and scheduler monitors silently. `LastError` and `OnError` tell what went wrong
- `Stop` on the DNS propagation and BGP monitors cancels the check that is running, `StopAsync` waits for it to end, and `IsRunning` tells whether they are active. `Stop-DDDnsPropagationMonitor` waits too
- **Changed:** uptime and DNS propagation monitors notify once when a problem starts and once when it ends, instead of at every check. The uptime callbacks (`OnDown`, `OnAny` and so on) still run for every probe
- **Changed:** `MonitorScheduler` reports a certificate 30, 14, 7, 3 and 1 days before it expires and once it has expired, instead of at every run. Hosts without a certificate are no longer reported as expiring on 0001-01-01
- **Changed:** `UptimeMonitor` probes up to eight URLs at the same time, so a site that hangs no longer delays alerts about the others. A site that does not answer within 30 seconds is down; it used to take 100
- `MonitorScheduler` says what changed, no longer takes failed SPF, DMARC or WHOIS lookups for changes, and completes its other checks when one fails
- **Changed:** the first check of `BgpPrefixMonitor` is the baseline and sends nothing. All networks that announce a prefix are compared, so an additional origin is reported and their order does not matter
- Webhook notifications are tried up to three times after timeouts and temporary errors. A reply such as 404 is an error instead of a success, and URLs that are not HTTP or HTTPS are refused
- Webhooks can be sent in the format of Slack or Microsoft Teams (`WebhookFormat`, `-WebhookFormat`). Slack addresses are recognized; both used to get plain text, which they reject
- `Start-DDDnsPropagationMonitor` and `Start-DDUptimeMonitor` write failed checks and notifications to the console. Before, only `LastError` showed them
- A notification that could not be sent is sent again at the next check, and an uptime snapshot that cannot be saved no longer hides an outage
- **Changed:** `DnsPropagationMonitor` no longer writes to the console. `Start-DDDnsPropagationMonitor` still does when no webhook is given

### DNSSEC on every name server
- The DNSSEC check asks each authoritative name server of a signed zone. Servers with keys that do not match the DS record, expired signatures or no DNSSEC at all are errors that name the server (`DnsSecAnalysis.NameServers`), and different keys on different servers are a warning. Validation through a resolver finds such a server only by chance. Dates and key tags are compared; the signatures of each server are not verified
- CDS and CDNSKEY records are read. Records that would break or remove DNSSEC once the parent zone follows them, that disagree with each other or that differ between name servers get a warning; a DS change that the parent zone has not applied yet is reported as information
- NSEC3 with extra hash iterations gets a warning, as RFC 9276 requires none
- A domain with broken DNSSEC shows its keys and name servers. Validating resolvers withhold them, so the check used to end with failed lookups
- DNS lookups use DnsClientX 2.4.0. A lost UDP packet no longer fails a lookup, forged replies are harder to slip in, and zones signed with ECDSA are also validated in Windows PowerShell 5.1
- DNSSEC verdicts follow DnsClientX 2.4.0. Correctly signed records of different lengths, such as the MX records of `cloudflare.com`, are no longer reported as broken. Missing names in zones that use NSEC3 Opt-Out, such as `com`, `net` and `org`, are "insecure" with the reason instead of "indeterminate"
- One DNS response can no longer cause unlimited DNSSEC signature or hash work (CVE-2023-50387, CVE-2023-50868)

### TLS cipher suites and subdomain takeover
- Added `Test-DDTlsCipherSuite`, `TestTlsCiphers` and `TlsCipherSuiteAnalysis`, which list every TLS version and cipher suite a server accepts, from SSL 3.0 to TLS 1.3, and rate them after RFC 9325. Suites that the local computer refuses to use, such as RC4, are found too. The other checks show only the suite that was negotiated
- `TakeoverCnameAnalysis` now checks whether the name at the provider is free (`Status`, `Evidence`). A free name is an error, a name in use is information, and the warning stays when the answers do not tell. Nothing is claimed at the provider. Also as `Test-DDDnsTakeoverCname` and `TestTakeover`
- `HostDnsStateResolver` finds the CNAME records that the resolver left out of an address answer. Names behind an alias were reported as having no address, and missing targets as missing names

### Certificates, cookies and HTTP/3
- The CAA check reads `issuevmc`, which limits who may issue the certificate of a BIMI logo (`CanIssueVmc`, `VmcIssuanceDenied`)
- Standing permissions at `_validation-persist` are listed (`CAAAnalysis.PersistentValidations`; `PersistentValidationsRead` is false when the lookup failed). With such a record a certificate authority can issue again without a new DNS challenge (ACME `dns-persist-01`). Records that have ended or cannot be read get a warning
- The HTTP check lists cookies without their values and warns about cookies without `Secure`, login cookies without `HttpOnly` and cookies that browsers reject
- The `HTTPSRECORDS` check asks over UDP whether a server that offers HTTP/3 answers (`QuicAnswered`), also on computers without HTTP/3 support
- Canceling a BIMI, robots.txt, TLS-RPT, subdomain, IP address, email address, passive DNS or HPKP check stops it instead of logging a failure

### DNS benchmark
- Added `DnsBenchmark`, which compares the DNS server you use now with Cloudflare, Google, Quad9, OpenDNS and AdGuard, or with servers of your choice (`--servers Quad9,Office=10.0.0.53`). It shows median and slow answer times and unanswered questions, and names a winner only when the difference is noticeable and unlikely to be chance (`DnsBenchmarkSummary`, `DnsBenchmarkConsoleView`)
- The current and the named public servers are asked with plain DNS, so that encryption does not count against some of them. `--https` asks the named ones with DNS over HTTPS. Servers given as an `https://` address always use it

### New cmdlets for existing checks
- Added `Test-DDDnsTrace`, `Get-DDDnsInventory`, `Test-DDDnsHttpsRecord`, `Test-DDDnsResolver` (`-DnsEndpoints` chooses the resolvers to compare), `Get-DDMicrosoft365Info`, `Get-DDNetworkIpInfo`, `Test-DDNetworkNtp` and `Test-DDNetworkSnmp`. These checks could only be run through `Test-DDDomainOverallHealth` or .NET
- Autodiscover says that a connection timed out instead of "The operation was canceled"
- Autodiscover recognizes a service that asks for a sign-in (`AuthenticationRequired`), which is how Microsoft 365 and Exchange answer. Every Microsoft 365 domain was reported as not answering. The JSON lookup sends an address as Microsoft expects, and no longer always fails
- Autodiscover is judged by its outcome. Clients try several addresses in turn, and one DNS record is enough, so an address that does not answer or a missing record is no longer reported. There is one warning when DNS sends clients to a service that does not answer, or when the DNS lookup itself fails. `Get-DDMicrosoft365Info` no longer writes errors for these attempts

### Stability
- `Build/Test-ApiCompatibility.ps1` and a CI check find public API changes that break projects building on the library
- A test keeps assessments stored as JSON readable, with every value
- SPF policies are followed for at most 100 lookups and 20 nested policies. Includes that multiply or never end used to keep a check running for minutes and use gigabytes of memory; they now report `ExceedsDnsLookups` with "at least" that many lookups and an incomplete address list
- Cancelling an SPF check stops its include, redirect and address lookups. `GetFlattenedSpf`, `GetFlattenedIpAnalysis`, `GetFlattenedIpAddresses`, `GetFlattenedSpfTree`, `PopulateProvenanceAsync` and `ComputeEffectiveSpfSendsAsync` have overloads that take a cancellation token, and `Get-DDDomainFlattenedSpfIp` stops on Ctrl+C
- The website scan and typosquatting comparison read pages in linear time. A page of 1 MB with unclosed tags could keep them busy for minutes
- WHOIS replies are limited to 1 MB and shared HTTP downloads to 128 MB. The exposed file and HPKP checks read only the response headers, so they no longer download the files they find

### Assessment report
- Added `DomainAssessmentReport`, a format-independent model of a run: per domain, every check with outcome, score, findings, evidence, recommendations and narrative guidance, plus area scores and a grade
- Added `AssessmentHtmlReport`, a single offline HTML report on the HtmlForgeX report shell with a summary, "fix first" list ordered by security exposure, coverage matrix across domains and a section per domain; it is the only HTML layout of the CLI `report` command and `Export-DDSecurityReport` (the Document and Dashboard layouts are removed; `-HtmlProfile` values stay accepted and are obsolete)
- Moved the HTML report to HtmlForgeX 3: pages for the summary, every check and each domain, charts and tables that work on a phone, a complete printable copy, and files about half the size. `AssessmentHtmlReport.Build` now returns a `ReportPackage`, and `AssessmentHtmlOptions.LibraryMode` is gone because the file is always self-contained
- Curated sections for Microsoft 365 and Desired state; a failed SPF or DMARC lookup reads as Unknown instead of Missing record
- Added `Show-DDSecurityReport` and the `DomainDetective.Reports.Console` package, which draw the assessment in the terminal: score, what to fix first, checks by area, SPF lookups and certificate expiry
- DMARC advice for deprecated tags now lists the RFC 9989 tags and no longer suggests keeping `pct` and `ri`
- `Export-DDSecurityReport -ExportFormat Json` now writes the assessment model
- Added `Converters.ConvertChecks(healthCheck)` and `DomainHealthCheck.LastVerifiedChecks` so every renderer converts exactly the checks that ran; the CLI, `Test-DDDomainHealth` and the HTML report generator share it
- Added `HealthCheckMonitoring` (routine, slow, intrusive or not per domain) and `DomainAssessmentBuilder.Rescore` for monitoring tools
- Removed the unused `BasicDomainReport`, `SimpleDomainReport`, `SpfHtmlReport`, `DomainSecurityReport` and HTML section writers
- Control characters in DNS records no longer break Word and PDF reports; they are shown as their number, such as `\u001B`
- A check that failed, was canceled or did not run is shown as incomplete, not as an error of the domain
- When results of several runs are combined, newer results of a domain that did not exist before replace the older ones
- DMARC aggregate reports without `sp`, `pct`, `envelope_from` or the SPF `scope`, and those with `np`, are read

### Command line
- `check` and `wizard` now show the same report as `Show-DDSecurityReport`: score, what to fix first and every check by area. `check --details` shows everything collected and `--summary` one line per check
- **Changed:** results go to standard output; errors, warnings, notices and progress go to standard error, so redirected and `--json` output holds only results
- **Changed:** a mistyped option or value is rejected with a suggestion and exit code 2 before anything runs. Unknown `--checks`, `--port-profiles`, `--dane-ports` and `--dns-endpoints` values used to be ignored
- **Changed:** exit codes are 0 for success, 1 for failure, 2 for a mistake in the command and 130 when canceled. `DesiredState` and the import commands return 1 when any domain or report failed, not only when all did
- **Changed:** `check --cert`, `--smime` and `--webscan` no longer need a domain, and honor `--json`
- **Changed:** `report` opens the result in a browser only from an interactive terminal; use `--open` to always open it. `DnsPropagation` asks for A records by default and `--servers-file` is relative to the current directory
- **Changed:** `ImportRegistrationSnapshot` no longer saves an empty snapshot when both RDAP and WHOIS fail
- **Changed:** the RDAP commands say so and return 1 when there is no data, instead of printing nothing
- Without arguments the CLI starts the guided scan in a terminal and shows help everywhere else
- `BuildDmarcRecord` and the `New-DDDmarcRecord -StepByStep` prompts no longer ask for `pct` and `ri`, which RFC 9989 retired. `-Percent` and `-ReportingInterval` still work and warn
- `Invoke-DDDomainWizard` uses the same prompts and report; its Email choice no longer fails on a check that needs a message
- The CLI and module now use ConsoleMonster instead of Spectre.Console
- `report --save-result` keeps the result when a report cannot be written
- **Changed:** `wizard --output html` writes the same report as `report`, with findings and advice, instead of a short page
- `--summary` shows the same status for a check as the report
- `ValidateEmail` rejects unknown DNS endpoint numbers

### Unexpected certificates
- The CT timeline adds the unexpired certificates Cert Spotter knows to the crt.sh history. crt.sh can be months behind, which hid recent certificates and reported "No currently active certificates" for domains that had them. When Cert Spotter cannot confirm this, the finding is information and `CurrentCertificatesFailureReason` says why
- The CT timeline compares valid certificates with the CAA policy of their names and lists those from an authority the policy does not allow (`UnexpectedCertificates`). New ones are a warning and appear under what to fix first; older ones can predate the policy and are information
- Added `Find-DDUnexpectedCertificate`, which can also compare with a list of expected issuers
- Issuers with "acme" in their name are no longer taken for Let's Encrypt

### Terminal views
- Certificate inventory commands show their result as a view instead of tables: what to renew first, risk by severity and reason, what changed with the old and new value, policy compliance, shared certificates, snapshot history and what a capture found and left out. The view leads with what needs attention; `--json`, `--csv` and `--ndjson` still hold every field
- `DnsPropagation` shows how many servers agree, what the others answer and which countries differ. `--compare` lists every server
- `DesiredState` shows each difference as required and found
- `Whois`, `TestRDAP`, `SpfTestHost` and `ValidateEmail` lead with the verdict: days until expiry, whether the server may send, and each step of the address check
- Added `check --browse` and `Show-DDSecurityReport -Browse` to look through the checks and their evidence in the terminal
- Added `Show-DDResult`, which draws the same views from the matching cmdlets
- `TestNtpServer`, `TestOpenResolver`, `TestRPKI`, `TestSMIMEA`, `AnalyzeARC`, `AnalyzeDnsTunneling`, `ImportDmarcForensic`, `AnalyzeMessageHeader` and the RDAP lookups for addresses, networks, contacts and name servers show the verdict, advice and evidence instead of raw properties
- `check --details` and the advanced wizard results show the report followed by the evidence for every check, and `check --cert`, `--smime` and `--webscan` have views
- `Show-DDResult` accepts the result of any check and the results of the subnet cmdlets
- Certificate checks report expired, revoked and untrusted certificates and host name mismatches as errors with advice. They only lowered the TLS grade before, so such a site could still score 70 to 100
- RDAP name servers include their addresses, status and dates, and SMIMEA results list the published records
- `DnsPropagationResult` now carries the domain that was looked up

### What changed
- Added `AssessmentComparer`, which compares two assessments and lists the checks that changed, worst first: new and resolved findings, changed settings and changed records. A check that could not run is "not known", never fixed or broken, and counters such as days until expiry are left out
- Added the `compare` command (`--json`, `--html`, `--fail-on-worse`), `report --save-result` to keep a result for it, and `Compare-DDSecurityReport`
- `AssessmentHtmlOptions.Previous` adds a page with the changes since an earlier assessment to the HTML report

### Subnets
- Added `Get-DDNetworkSubnet`, `Test-DDNetworkSubnet`, `Split-DDNetworkSubnet` and `Merge-DDNetworkSubnet` for IPv4 and IPv6, with the same calculations in `IpSubnetCalculator` for .NET
- Added a subnet calculator to the website that runs entirely in the browser

### PowerShell exports
- A failed export is now an error instead of a warning, so `-ErrorAction Stop` and `$?` notice it. The same goes for a domain whose check fails unexpectedly
- Exporting several domains to one file puts all of them in it instead of keeping only the last one. With JSON the file is keyed by domain, except for `Export-DDSecurityReport`, which keeps its `domains` list
- `-ExportFormat Json` works on every check command that offers it (`Export-DDSecurityReport` still can't write message headers as JSON), and the email authentication commands also write Excel and Markdown
- Relative export paths follow the current PowerShell location. A folder that can't be used is reported instead of writing the report elsewhere
- Relative input, store and cache paths follow the current PowerShell location too, for example `Get-DDCertificateInventoryRisk -CacheDirectory`, `Test-DDDesiredState -DesiredStatePath` and `Import-DDDmarcReport -Path`. They used the folder PowerShell was started in, so a cache could look empty after `Set-Location`
- `Test-DDWebsite` and `Test-DDWebsiteStaticScan` write the exports they accept
- Generated file names are valid for URLs and IPv6 addresses
- Report examples no longer use the unsupported `Detailed` scope
- **Changed:** `Test-DDDmarcAggregate` writes one summary over all reports from the pipeline, `-Deduplicate` works across them, `-Json` writes only JSON, and a missing file is an error. HTML, Word and Markdown exports contain the rows
- `Test-DDDnsPropagation` and `Start-DDDnsPropagationMonitor` find `-ServersFile` in the current location, then in the module folder. `-SnapshotPath` follows the current location too

### HTTPS records
- Added the opt-in `HTTPSRECORDS` check (`VerifyHttpsRecordsAsync`, `HttpsRecordsAnalysis`). It compares the HTTPS records of a website with its servers: malformed values, targets without an address, wrong address hints, closed ports and HTTP/2 that is offered but not used
- The same check reads the Encrypted Client Hello configuration and reports one that browsers cannot use, or a public name without a valid certificate, which locks visitors out after a key change

### Fixes
- SPF checks count names that resolve to nothing and warn above the limit of two, where receivers stop with a permanent error. The host evaluation returns that error too
- BIMI logos are checked against the SVG Tiny PS profile that mailbox providers require. The check no longer insists on 64 by 64 pixels, only on a square logo
- RDAP reports an expired domain registration as an error instead of leaving it out
- Assessments no longer leak between checks that run in parallel: each `AssessmentCollector` now records only events from its own execution flow (previously, for example, HTTP header warnings appeared under MX)
- Wildcard DNS results now name the analyzed domain, so they appear in reports

### Packaging and releases
- Build and publish the nine NuGet packages and PowerShell module with one three-part version in the `1.0.x` series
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

### Early development
- Includes CLI and PowerShell module
- Supports checks for SPF, DMARC, DKIM, CAA, NS, SOA, DNSSEC and DANE/TLSA records
- Enabled trimming on CLI and example projects with partial mode to align with .NET 8 NativeAOT guidance
- Added TTL analysis for common DNS record types
- New `Test-DnsTtl` PowerShell cmdlet
- DNSSEC validation now walks the delegation chain and checks DS records
- DNSSEC analysis summarizes any mismatches for each chain element
- SOA analysis now validates serial number format and suggests using `YYYYMMDDnn`
  when an invalid pattern is detected
- Evaluate Strict-Transport-Security header for preload readiness
- Added property to report if the `preload` token is present
- Added tests for headers from hstspreload.org
