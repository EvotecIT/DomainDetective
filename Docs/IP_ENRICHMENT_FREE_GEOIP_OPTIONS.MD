# IP Enrichment and IP Intelligence

DomainDetective answers four questions about an address: who runs the network, where the address is, what kind of
network it is (cloud, CDN, hosting, enterprise, ISP or education) and who to contact about abuse. The answers come from
providers the caller chooses. Nothing large is bundled: geolocation and ASN datasets are downloaded by the caller into a
folder the caller owns.

## Building blocks

| Piece | Type | What it does |
| --- | --- | --- |
| Provider contract | `IIpIntelligenceProvider` | `LookupAsync(IPAddress)` returns an `IpIntelligenceRecord` (country, region, city, ASN, AS organisation, network, holder, abuse contact) with its `Source`, and the provider's `Attribution`. |
| Offline datasets | `IpRangeDataset` | DB-IP Lite (country, city, ASN), IPinfo Lite and MaxMind GeoLite2 CSV loaded into sorted arrays and searched with a binary search. IPv4 and IPv6. Nested ranges resolve to the most specific one. |
| Registration data | `RdapRegistrationProvider` | The registered country (marked `IpLocationBasis.Registration`, not geolocation), network range, name and type, holder and abuse contact from RDAP. |
| Combining | `IpIntelligenceResolver` | Asks providers in order. Location comes from the first provider with a country, the AS from the first with an ASN, and so on. The result names the source of each value, lists the attributions to show and records provider errors instead of failing. |
| Downloads | `IpDatasets` | Downloads a dataset into a folder, checks that it loads, swaps it in atomically and writes a manifest (version, source URL, SHA-256, range count). |
| Hosting ranges | `HostingRangeCatalog`, `HostingRangeUpdater` | Published ranges of AWS, Google Cloud, Microsoft Azure, Oracle Cloud, Cloudflare, Fastly, Akamai, DigitalOcean and Linode, plus a short list of provider autonomous systems. |
| Classification | `IpNetworkClassifier` | Turns the hosting match, AS organisation, RDAP network type, name and holder into an `IpNetworkClassification` with the evidence that decided it. |
| Orchestration | `IpEnrichmentAnalysis` | Discovers apex, MX and NS addresses, adds PTR, RDAP and hosting data, and uses `IpIntelligence` (an `IpIntelligenceResolver`) for location and ASN when set. |

`GeoIpAnalysis` still loads the small "ip,country,region" CSV format (the first column may now be an address, a CIDR
prefix or a "first-last" range) and asks providers added with `AddProvider` first. The embedded `Data/geoip.csv` is
sample data for tests only.

## Choosing providers

| Provider | Gives | Account | Licence | Update cadence | Memory when loaded |
| --- | --- | --- | --- | --- | --- |
| DB-IP IP to Country Lite | Country | None | CC BY 4.0 | Monthly | About 16 MB (0.7 million ranges) |
| DB-IP IP to City Lite | Country, region, city | None | CC BY 4.0 | Monthly | About 190 MB (7 million ranges) |
| DB-IP IP to ASN Lite | ASN, AS organisation | None | CC BY 4.0 | Monthly | About 18 MB (0.5 million ranges) |
| IPinfo Lite | Country, ASN, AS organisation | Free token | CC BY-SA 4.0 | Daily | Depends on release |
| MaxMind GeoLite2 Country, City, ASN (CSV) | Country / city / ASN | Free account ID and licence key | GeoLite EULA | Twice weekly | Depends on edition |
| RDAP (`RdapRegistrationProvider`) | Registered country, network, holder, abuse contact | None | Registry terms of use | Live, cached 30 days | Bounded cache |

Figures for DB-IP are from the December 2026 release. A typical service setup is DB-IP City Lite (or Country Lite when
memory matters) plus DB-IP ASN Lite for location and AS, with RDAP for registration and abuse data:

```csharp
string folder = @"D:\Data\ip-datasets";
await IpDatasets.UpdateAsync(IpDatasetKind.DbIpLiteCity, folder);
await IpDatasets.UpdateAsync(IpDatasetKind.DbIpLiteAsn, folder);

var rdap = new RdapClient();   // IANA bootstrap, 30-day cache, polite per-registry limits
var resolver = new IpIntelligenceResolver(new IIpIntelligenceProvider[] {
    IpDatasets.Load(IpDatasetKind.DbIpLiteCity, folder),
    IpDatasets.Load(IpDatasetKind.DbIpLiteAsn, folder),
    new RdapRegistrationProvider(rdap)
});

IpIntelligenceResult result = await resolver.LookupAsync("192.0.2.10");
// result.CountryCode, result.City, result.Asn, result.AsOrganization, result.LocationSource, result.AsnSource,
// result.Organization, result.AbuseContact, result.Attributions
```

For `IpEnrichmentAnalysis`, set `IpIntelligence` to a resolver holding the datasets only. The analysis already queries
RDAP for every address, and the registered country fills in when no dataset has a location.

A provider of your own (a paid API, an internal IPAM) implements `IIpIntelligenceProvider` and goes into the same list.

## Licences and attribution

Free datasets come with obligations. `IpIntelligenceResult.Attributions` and `IpEnrichmentAnalysis.Attributions` list
the providers whose values appear in a result; anything that shows those values (a report, a page, an export) must
show each `IpDataAttribution.Notice`, linked to `IpDataAttribution.Url`.

| Provider | Notice to show | Other terms |
| --- | --- | --- |
| DB-IP Lite | "IP Geolocation by DB-IP", linking to https://db-ip.com | CC BY 4.0. |
| IPinfo Lite | "IP address data powered by IPinfo", linking to https://ipinfo.io | CC BY-SA 4.0: data derived from it and shared must keep the same licence. |
| MaxMind GeoLite2 | "This product includes GeoLite2 data created by MaxMind, available from https://www.maxmind.com" | GeoLite EULA: needs an account, and copies must be replaced with new releases and old ones deleted within 30 days. `IpDatasets.UpdateAsync` replaces the previous copy in place. |
| RDAP | "Registration data from the regional internet registries (RDAP)" | Each registry's terms of use apply; RDAP data describes registration, not location. |

The datasets are not redistributed with DomainDetective. Each consumer downloads them under its own acceptance of the
provider's terms.

## Updating datasets

`IpDatasets.UpdateAsync(kind, folder, options)`:

1. Downloads to a temporary name in `folder`. DB-IP is fetched from its public monthly URL
   (`https://download.db-ip.com/free/dbip-<edition>-lite-<yyyy-MM>.csv.gz`) and falls back to the previous month while a
   new month's file is not out yet. IPinfo needs `IpinfoToken`. MaxMind needs `MaxMindAccountId` and
   `MaxMindLicenseKey`, sent with HTTP basic authentication; the ZIP is extracted to a folder of CSV files.
2. Loads the download. A file that does not parse or has no ranges is deleted and the previous dataset stays in place.
3. Swaps the new file (or folder) in and writes `<name>.manifest.json` with the version, source URL without
   credentials, SHA-256 and range count.
4. Returns the loaded `IpRangeDataset` in `IpDatasetUpdateResult.Dataset`, so a service can switch to it without loading
   the file again.

A DB-IP release the folder already holds is not downloaded again unless `Force` is set, so a daily schedule is cheap.
IPinfo and MaxMind are downloaded on every call; schedule those to the provider's cadence.

## RDAP

`new RdapClient()` now:

- finds the authoritative registry for a domain, address or AS from the IANA bootstrap files
  (`https://data.iana.org/rdap/{dns,ipv4,ipv6,asn}.json`), downloaded on first use and refreshed daily, and falls back to
  rdap.org when the bootstrap has no match or cannot be downloaded. `RdapBootstrap.Load` seeds a registry from a stored
  copy. A client built with an explicit base URL keeps querying that server only.
- caches IP network and autonomous-system responses for 30 days (`RdapClientOptions.CacheTtl`), keyed by the address
  or AS number looked up. A response is not reused for neighbouring addresses: registries answer each address with
  its most specific registration, and a block reassigned inside a network has its own holder and abuse contact.
  `RdapMemoryCache.Export()` and `Import()` move the entries to and from storage the caller owns; `IRdapCache` lets a
  caller keep them in a database instead.
- limits requests per registry host (two at a time, 100 ms apart by default) and honours `429` and `503` responses with
  `Retry-After`, pausing every request to that host. A server asking for a wait longer than a minute fails the request at
  once instead of blocking. One `RdapRateLimiter` is shared by all clients unless a client is given its own.

`RdapIpNetwork` carries the handle, type, parent handle, IP version, events (`Registered`, `LastChanged`), the registrant
and `AbuseContact` (from the `abuse` entity at any nesting level). `RdapAutnum` carries the country, entities, events,
registrant and abuse contact. `RdapEntity.Contact` reads name, organisation, e-mail addresses and phone numbers from the
vCard.

## Hosting ranges

`Data/hosting_ranges.tsv.gz` is rebuilt by `Scripts/Update-HostingRanges.ps1`, which builds the library and runs
`HostingRangeUpdater`. Applications can run the same update at run time and load the result:

```csharp
HostingRangeUpdateResult update = await HostingRangeUpdater.UpdateAsync(@"D:\Data\hosting_ranges.tsv.gz");
analysis.HostingRanges = update.Catalog;            // or HostingRangeCatalog.LoadFile(path) after a restart
```

Microsoft publishes the Azure service-tag file under a new name every week. The updater reads the current link from
the download details page (`HostingRangeUpdater.AzureServiceTagsPage`). If Microsoft changes that page, the update fails
with a clear message and the previous file stays in place; pass `HostingRangeUpdateOptions.AzureServiceTagsUrl` (or
`-AzureServiceTagsUrl` to the script) with the file's direct URL. Azure is represented by the regional `AzureCloud.*`
tags, the global `AzureCloud` tag and `AzureFrontDoor.Frontend` (as a CDN).

## Classification

`IpNetworkClassifier.Default` uses `Data/ip_network_classification.json`. Checks run from strongest to weakest:

1. A published provider range (High confidence) or a provider autonomous system (Medium) from the hosting catalog.
2. Words in the RDAP holder (Medium) or network name (Low).
3. A registry type that marks an end-user assignment (`ASSIGNED PI`, `DIRECT ASSIGNMENT`, ...) as Enterprise (Low).
4. Words in the AS organisation (Medium).
5. The remaining registry types, for example `ALLOCATED PA` as ISP (Low).

Load different rules with `IpNetworkClassifier.Parse` or `LoadFile` and set `IpEnrichmentAnalysis.NetworkClassifier`.

## Other free sources considered

| Option | Notes |
| --- | --- |
| IP2Location LITE | Usable offline with attribution and signup; redistribution needs a separate licence, so it is not wired in. |
| ip-api.com free endpoint | HTTP only, 45 requests a minute and non-commercial; not suitable as an automated default. |
| RIPEstat prefix-overview | Used for the announced origin AS (`IpNetworkMetadata`), shared by the NS, DNS propagation and DMARC aggregate analyses. Not a geolocation source. |

## Sources checked

- DB-IP Lite downloads: https://db-ip.com/db/lite.php
- IPinfo Lite: https://ipinfo.io/lite
- MaxMind GeoLite: https://dev.maxmind.com/geoip/geolite2-free-geolocation-data/ and https://www.maxmind.com/en/geolite2/eula
- RDAP bootstrap (RFC 9224): https://data.iana.org/rdap/
- Azure service tags: https://www.microsoft.com/en-us/download/details.aspx?id=56519
- Oracle Cloud ranges: https://docs.oracle.com/en-us/iaas/tools/public_ip_ranges.json
- DigitalOcean and Linode geofeeds (RFC 8805): https://digitalocean.com/geo/google.csv and https://geoip.linode.com/
