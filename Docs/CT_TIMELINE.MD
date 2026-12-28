# Certificate Transparency Timeline (Discovery)

## What this check does

The CT Timeline check builds a time-series view of certificate issuance for a target domain using certificate transparency (CT) observations. It summarizes:

- First/last seen CT entry timestamps (UTC)
- Issuer diversity (unique certificates per issuer)
- Validity status (active/expired/not-yet-valid) based on `not_before`/`not_after` when provided
- Issuance velocity signals (last 7 / last 30 days)

Use this to spot unusual issuance patterns, potential mis-issuance, or rapid certificate churn.

## Data captured

- Query status: success/failure + reason (when available)
- CT observation counts:
  - total rows processed
  - unique certificates observed (deduped)
  - first/last seen timestamps (UTC)
- Issuer diversity:
  - issuer counts (unique certificates; best-effort based on CT payload)
- Validity posture:
  - active/expired/not-yet-valid counts (best-effort)
  - wildcard certificate counts
- Issuance velocity:
  - unique certificates issued in last 7 / 30 days (based on CT entry timestamp)
- Timeline buckets:
  - monthly buckets (year-month)
  - unique certificate counts
  - distinct issuer counts
- Recent certificate sample:
  - bounded list of most recent certificates with issuer, CN, validity status, and wildcard flag

## Sources

crt.sh supplies the history, including expired certificates, but can be months behind. Cert Spotter lists only unexpired certificates and adds those that crt.sh does not have yet. A certificate both list is counted once.

- `Source` names the source of the history. It is `certspotter` when crt.sh failed or had nothing; after a failure `PartialResults` is set, because the history is then incomplete.
- Without an account Cert Spotter allows about 10 requests an hour, and a scan makes at least two per domain, because only an empty page ends the list. When it does not answer, `CurrentCertificatesFailureReason` says why and recent certificates may be missing.
- Set `UseCertSpotterFallback` to `false` to use crt.sh alone. A configured `Provider` that answers replaces both.

## Certificates from unexpected issuers

Every valid certificate is compared with the CAA policy that applies to its names, found the way an authority finds it: at the name itself, then at each parent. `UnexpectedCertificates` lists those whose issuer the policy does not allow, newest first.

- Authorities apply CAA when they issue a certificate. One issued in the last 30 days is a warning; an older one can predate the policy, so it is only information.
- Nothing is reported when there is no policy or when the CAA names of the issuer are not known.
- Up to 200 names are looked up, for the newest certificates first. The search for policies also stops after three failed lookups.
- When a lookup fails, a record of the policy cannot be read or the limit is reached, `CaaComparisonFailureReason` says so and the affected certificates are not listed.

Fill `ExpectedIssuers` with the authorities you use (`DigiCert`, `digicert.com`) to list every other valid certificate. The CAA policy is not compared then:

```powershell
Find-DDUnexpectedCertificate -DomainName example.com -ExpectedIssuer 'DigiCert', "Let's Encrypt"
```

## Controls / tuning

The primary implementation lives in `DomainDetective.CertificateTransparencyTimelineAnalysis`.

- `CrtShWildcardUrlTemplate`: CT query URL template for wildcard query (subdomains), default uses crt.sh.
- `CrtShExactUrlTemplate`: CT query URL template for exact-name query (apex-only certificates).
- `ExpectedIssuers`: authorities the domain is supposed to use.
- `QueryOverride`: test/offline hook to supply CT JSON directly.

Performance / hygiene caps:

- `MaxCtRowsToProcess` (default: `10_000`): caps processed CT rows across all queries.
- `MaxUniqueCertificates` (default: `10_000`): caps the number of unique certificates tracked.
- `MaxTimelineBuckets` (default: `240`): caps the number of monthly buckets kept.
- `MaxRecentCertificates` (default: `200`): caps the number of recent-certificate sample rows.

When a cap is hit, `ResultsCapped` is set and an informational assessment is emitted.

## Output surfaces

- HTML report: renders a “CT Timeline” section (summary + findings + timeline buckets + recent sample + references).
- Word/PDF report: renders a “CT Timeline” section (summary + findings + evidence tables).
- Excel report (net10.0): renders a “CT Timeline” block (summary + timeline + recent sample tables).

## Notes and limitations

- CT data is an observation set, not a complete certificate inventory.
- Some CT rows may omit validity window fields; validity status is best-effort.
- Very large domains may hit caps; raise limits cautiously if needed.
- Provider behavior and budgets differ by source. See [CT_PROVIDERS.MD](CT_PROVIDERS.MD) before using CT timeline or discovery paths in a service workflow.

