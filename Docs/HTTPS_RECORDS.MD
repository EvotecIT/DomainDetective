# HTTPS records and Encrypted Client Hello

Browsers look up the HTTPS record (RFC 9460) of a site before they connect. It can name the protocols, port and addresses to use, and carry the keys for Encrypted Client Hello (ECH, RFC 9849), which hides the host name from the network. A wrong record can make a site slow or unreachable in a browser while an ordinary web check still passes.

`HTTPSRECORDS` reads the records of a domain and its `www` name, and compares them with the servers. It is opt-in, so it doesn't run with the default checks.

```powershell
Test-DDDomainOverallHealth -DomainName example.com -HealthCheckType HTTPSRECORDS
```

```csharp
var health = new DomainHealthCheck();
await health.VerifyHttpsRecordsAsync("example.com");
foreach (HttpsServiceRecord record in health.HttpsRecordsAnalysis.Records) {
    Console.WriteLine($"{record.Name}: {string.Join(", ", record.Alpn)} ECH: {record.HasEch}");
}
```

## Findings

| Code | Severity | Meaning |
| --- | --- | --- |
| `HTTPSRECORDS.Malformed` | Error or warning | Browsers ignore the record: a value is invalid (error) or it requires an unknown parameter (warning). |
| `HTTPSRECORDS.Target.Unresolved` | Error or warning | The target has no address (error), or an alias says that the site does not exist (warning). |
| `HTTPSRECORDS.Endpoint.Refused` | Error | The address and port of the record refuse connections. |
| `HTTPSRECORDS.Alias.Conflict` | Error or warning | Alias records that form a loop (error), several alias records, or an alias next to other records (warning). |
| `HTTPSRECORDS.Hint.Mismatch` | Warning | None of the suggested addresses is an address of the target. |
| `HTTPSRECORDS.Hint.NotPublic` | Warning | A suggested address is private or reserved. |
| `HTTPSRECORDS.Http2.NotNegotiated` | Warning | The record offers HTTP/2 and the server does not. |
| `HTTPSRECORDS.Ech.Malformed` | Error | The ECH configuration cannot be read. |
| `HTTPSRECORDS.Ech.Unusable` | Warning | No configuration has a version, key mechanism and cipher suite that browsers know. |
| `HTTPSRECORDS.Ech.PublicNameUntrusted` | Warning | The server has no valid certificate for the ECH public name. |
| `HTTPSRECORDS.QueryFailed`, `HTTPSRECORDS.ProbeFailed` | Warning | A lookup or connection failed, so the result is incomplete. |

The public name matters when keys change. A browser with an old key gets the new one from the server, but accepts it only with a valid certificate for the public name. Without that certificate the site does not open until the cached record expires.

A domain without HTTPS records passes, because they are optional.

## Limits

- The check reads and compares the ECH configuration. It does not make a connection with ECH, so it cannot tell whether the server still has the private key.
- HTTP/3 is shown but not tested, so nothing is contacted when a record offers only HTTP/3. HTTP/2 is tested on .NET 10 and later, not on .NET Framework.
- Aliases are followed to the records they lead to. The eight preferred records of a name are checked.
- One address is contacted per record, an address hint if there is one. Private addresses are never contacted, and a target that has no other makes the result incomplete.
