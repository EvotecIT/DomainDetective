# Endpoint rule packs

`EndpointRulePackEvaluator` evaluates versioned data against an explicitly identified endpoint observation. It does not probe a server, delete inventory, or approve migration exceptions. Pack data and its schema ship under `EndpointRulePacks` in the package; generic built-ins are also embedded so ordinary consumers require no external file.

```csharp
var options = new EndpointRulePackOptions();
options.Packs.Add(new EndpointRulePack { Id = "hosting-stubs", Enabled = false });
var evaluator = new EndpointRulePackEvaluator(options);
var endpoint = CertificateEndpointIdentity.Create("www.example.test", 443, "tls");
var identity = new CertificateObservationIdentity("tls-live", fingerprint, endpoint, observationId, "https-443", "outside");
var hits = evaluator.Evaluate(input, identity, observedAtUtc);
var counts = evaluator.Summarize(hits);
```

Set `UseBuiltInPacks = false` to start without defaults. Pack overrides inherit built-in version and rules; definitions with the same rule id replace that rule. Disabled packs and rules remain deployment configuration, but do not participate in evaluation. Additional packs require a three-part version. Invalid ids, versions, matcher types, CIDRs, regular expressions and effects fail before inventory processing. Regular expressions have a 100 ms budget per match.

Each rule combines every `allOf` matcher with at least one `anyOf` matcher when alternatives are present. Matcher values are alternatives. DNS suffixes require label boundaries. A missing live issuer never satisfies a `live-issuer` condition. Current Azure service tags may be supplied through `EndpointAttributionInput.AzureServiceTags`; point-in-time seeds retain the pack's version/provenance. A `hosting-provider` condition matches an observed address inside a cloud or CDN provider's published ranges; each value names the provider (`Cloudflare`, `Google Cloud`) or the kind of range (`cdn`, `cloud`). It reads the bundled `HostingRangeCatalog` unless `EndpointAttributionInput.HostingRanges` supplies another.

Provider packs default to `tag-only`. An explicit deployment `expected` value is metadata for organizational policy, not a result of technical detection. A consumer may remove healthy expected endpoints from a migration queue, but must still raise expiry and certificate/hostname/chain-validation failures. `exclude-from-owner-views` and `quarantine` describe reversible projections over retained observations.

A rule or pack may carry a `category`: a lower-case id that groups rules for reporting. A rule's own category wins over its pack's, and an overlay that omits the pack category keeps the built-in one. Categories never change the effect. The built-ins use `infrastructure` (local names, loopback, hosting stubs, provisioning pointers, reverse DNS, cPanel service names), `third-party` (vendor namespaces) `vendor-managed` (NameShield, Azure Front Door, CDN, Traffic Manager, Microsoft 365 managed services, and the `platform-managed` pack: certificates AWS, Microsoft, CDNs and SaaS or hosting platforms issue and renew themselves) and `automated` (certificates from free ACME CAs such as Let's Encrypt; it names the issuer, not who runs the automation, so a platform rule can match the same endpoint). Platform rules require both a platform signal (an address range or a CNAME target) and an issuer the platform automates. An Amazon certificate needs a CNAME to an AWS service that always terminates TLS itself (CloudFront, Amplify, App Runner), because exported ACM certificates can run on the organization's own servers, including behind a load balancer that passes TLS through. A cloud address range alone is not a platform signal: a server the organization runs on cloud compute can use the same issuers. Issuers that also sell certificates, such as SSL.com, are not treated as platform signals, so a certificate the organization bought and uploaded to a CDN stays uncategorized. `EndpointRuleCategories` holds these ids plus `security-awareness`, which is never built in because phishing-simulation domains belong to one organization. A deployment may define further ids. Each hit reports the resolved `Category`; consumers decide the labels, the order when an endpoint matches several categories, and what an uncategorized endpoint means.

```json
{ "packs": [
  { "id": "awareness-decoys", "version": "1.0.0", "category": "security-awareness",
    "rules": [ { "id": "simulation", "label": "Phishing simulation", "effect": "exclude-from-owner-views",
      "anyOf": [ { "type": "hostname-suffix", "values": [ "decoy.example.test" ] } ] } ] },
  { "id": "hosting-stubs", "category": "shared-hosting" }
] }
```

Hits retain pack/rule versions, actual signals, source identity, fingerprint, endpoint, profile, vantage and observation time. `Summarize` reports every enabled rule, including zero-hit rules; it counts distinct observations, endpoints and hosts independently. Duplicate hit inputs are idempotent. Exclusion totals are unique across rules, and `OverlappingHits` records the extra hits instead of inflating inventory totals. Summarize one explicit population/snapshot at a time.

The existing `EndpointAttributionDetector` scorer consumes the same provider data. Its confidence/candidate semantics remain distinct from exact pack predicates and consumer policy. Front Door, CDN and Traffic Manager retain different service identities even when a deployment groups them for reporting.

A matcher's `attributionEnabled` value defaults to `true`. Set it to `false` when a predicate belongs only to pack classification. The Front Door point-in-time address seeds use this distinction: they remain available to classification with live issuer evidence, while legacy attribution continues to use the caller's current Azure service-tag catalog without scoring the same address twice.

An optional rule `attributionServices` list preserves a different service scope for legacy scoring. When omitted, scoring uses `services`. The built-in HTTP provider rules keep `HTTPS` and `HTTPS-Alt` for legacy attribution while their classification predicates also accept raw `tls` observations. A timed-out hostname or CNAME regular expression counts as a non-match for that operand; later operands and other rules still run.

Issuance/name assertions set `CertificateObservationIdentity.IsEndpointObservation` to false. They may match name rules, but never contribute live issuer, address or CNAME evidence, service-scoped rules, or endpoint counts. Summaries count all supplied source assertions once regardless of other live evidence for that host. A report leaves the issuance port empty and labels the observation scope.

The `cname-regex` matcher applies a bounded, case-insensitive expression to each observed CNAME target. It preserves exact and wildcard target patterns when adapting an earlier configuration; it does not broaden an exact target into a suffix rule.

## Independent provider roles

Use `providerRole` alongside `providerId` to describe a technical function. The bundled rules distinguish DNS, delivery, application, hosting and certificate management. An ACME issuer match leaves the automation operator unspecified. Local rules can use another stable lower-case identifier such as `issuer`. An issuer alone does not establish who operates the application or manages renewals.

`EndpointRuleHit.ProviderRole` identifies the function of a matched rule. For scoring, `EndpointAttributionDetector.Detect(input).ByRole` keeps candidates, confidence, competing evidence and ties separate for each function. Rules with no role use the empty key. The existing top-level primary and ambiguity fields still compare the entire candidate set. A matching rule remains evidence, independent of how a deployment chooses to classify or exclude an endpoint.

## Offline Azure service tags

Load a maintained JSON file with `AzureServiceTagCatalog.LoadSnapshot(path)`. The snapshot uses the file modification time and records the file name, cloud and change number. Preserve the retrieval timestamp when copying the file. Check `snapshot.IsCurrent(now, maximumAge)` before assigning it to `EndpointAttributionInput.AzureServiceTags`. A future date fails this check. Refresh by replacing the file with a validated snapshot and loading it again. The reader performs no network operations.
