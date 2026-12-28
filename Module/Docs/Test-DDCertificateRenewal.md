---
external help file: DomainDetective-help.xml
Module Name: DomainDetective
online version: https://github.com/EvotecIT/DomainDetective
schema: 2.0.0
---
# Test-DDCertificateRenewal
## SYNOPSIS
Shows which public certificates under a domain are renewed by hand.

## SYNTAX
### DomainName (Default)
```powershell
Test-DDCertificateRenewal [-DomainName] <string[]> [-Options <CertificateRenewalCadenceOptions>] [-DisableParallel] [-ThrottleLimit <Int32>] [-MaxParallelism <Int32>] [-DnsParallelism <Int32>] [-DnsEndpoints <DnsEndpoint[]>] [-MultiResolverStrategy <MultiResolverStrategy>] [-MultiResolverMaxParallelism <Int32>] [<CommonParameters>]
```

### Issuance
```powershell
Test-DDCertificateRenewal -Issuance <CertificateIssuance[]> [-Options <CertificateRenewalCadenceOptions>] [-DisableParallel] [-ThrottleLimit <Int32>] [-MaxParallelism <Int32>] [-DnsParallelism <Int32>] [-DnsEndpoints <DnsEndpoint[]>] [-MultiResolverStrategy <MultiResolverStrategy>] [-MultiResolverMaxParallelism <Int32>] [<CommonParameters>]
```

## DESCRIPTION
Reads the domain's certificate history from certificate transparency, groups the certificates by the name they are
issued for, and classifies each series from its renewal dates alone: Automated, Manual, Irregular or
InsufficientHistory. The issuer never decides the verdict. Each series also carries the next step of the
CA/Browser Forum lifetime schedule and how many renewals a year it needs then.

When DOMAINDETECTIVE_DDCT_URL is set, the history is read from that DDCT instance before crt.sh.

## EXAMPLES

### EXAMPLE 1
```powershell
Test-DDCertificateRenewal -DomainName example.com
```


### EXAMPLE 2
```powershell
'example.com', 'example.org' | Test-DDCertificateRenewal | Where-Object Verdict -eq 'Manual' | Sort-Object NextExpiry | Select-Object Domain, Name, Issuer, Cadence, NextExpiry, RenewalsPerYearAtNextStep
```


### EXAMPLE 3
```powershell
$history = Import-Csv .\issuances.csv | ForEach-Object { [DomainDetective.CertificateIssuance] @{ Name = $_.Name; Issuer = $_.Issuer; NotBeforeUtc = [datetime] $_.NotBefore; NotAfterUtc = [datetime] $_.NotAfter } }
Test-DDCertificateRenewal -Issuance $history
```


## PARAMETERS

### -DisableParallel
Disable parallel execution for cmdlet-level work.

```yaml
Type: SwitchParameter
Parameter Sets: DomainName, Issuance
Aliases: None
Possible values:

Required: False
Position: named
Default value: None
Accept pipeline input: False
Accept wildcard characters: False
```

### -DnsEndpoints
Optional list of resolver endpoints to use (multi-resolver).

```yaml
Type: DnsEndpoint[]
Parameter Sets: DomainName, Issuance
Aliases: None
Possible values: System, SystemTcp, Cloudflare, CloudflareSecurity, CloudflareFamily, CloudflareWireFormat, CloudflareWireFormatPost, CloudflareJsonPost, Google, GoogleWireFormat, GoogleWireFormatPost, GoogleJsonPost, Quad9, Quad9ECS, Quad9Unsecure, OpenDNS, OpenDNSFamily, CloudflareQuic, Quad9Http3, Quad9Quic, GoogleQuic, AdGuard, AdGuardFamily, AdGuardNonFiltering, NextDNS, DnsCryptCloudflare, DnsCryptQuad9, DnsCryptRelay, RootServer, CloudflareOdoh, Custom, CleanBrowsingSecurity, CleanBrowsingAdult, CleanBrowsingFamily, ControlD, ControlDMalware, ControlDAds, ControlDFamily, ComodoSecureDns, DnsWatch

Required: False
Position: named
Default value: None
Accept pipeline input: False
Accept wildcard characters: False
```

### -DnsParallelism
DNS resolver concurrency hint for health checks.

```yaml
Type: Int32
Parameter Sets: DomainName, Issuance
Aliases: None
Possible values:

Required: False
Position: named
Default value: None
Accept pipeline input: False
Accept wildcard characters: False
```

### -DomainName
Domain name(s) whose certificate history is read from certificate transparency.

```yaml
Type: String[]
Parameter Sets: DomainName
Aliases: None
Possible values:

Required: True
Position: 0
Default value: None
Accept pipeline input: True (ByValue, ByPropertyName)
Accept wildcard characters: False
```

### -Issuance
Issued certificates to classify instead of querying certificate transparency.

```yaml
Type: CertificateIssuance[]
Parameter Sets: Issuance
Aliases: None
Possible values:

Required: True
Position: named
Default value: None
Accept pipeline input: False
Accept wildcard characters: False
```

### -MaxParallelism
Maximum concurrent health checks within a single domain run.

```yaml
Type: Int32
Parameter Sets: DomainName, Issuance
Aliases: None
Possible values:

Required: False
Position: named
Default value: None
Accept pipeline input: False
Accept wildcard characters: False
```

### -MultiResolverMaxParallelism
Maximum number of resolvers to query in parallel (null = all).

```yaml
Type: Int32
Parameter Sets: DomainName, Issuance
Aliases: None
Possible values:

Required: False
Position: named
Default value: None
Accept pipeline input: False
Accept wildcard characters: False
```

### -MultiResolverStrategy
Strategy used when multiple DNS endpoints are provided.

```yaml
Type: MultiResolverStrategy
Parameter Sets: DomainName, Issuance
Aliases: None
Possible values: FirstSuccess, FastestWins, SequentialFallback, RoundRobin, Random, Hedged

Required: False
Position: named
Default value: None
Accept pipeline input: False
Accept wildcard characters: False
```

### -Options
Thresholds for the verdict; the defaults when omitted.

```yaml
Type: CertificateRenewalCadenceOptions
Parameter Sets: DomainName, Issuance
Aliases: None
Possible values:

Required: False
Position: named
Default value: None
Accept pipeline input: False
Accept wildcard characters: False
```

### -ThrottleLimit
Maximum number of concurrent items for cmdlet-level parallel work.

```yaml
Type: Int32
Parameter Sets: DomainName, Issuance
Aliases: None
Possible values:

Required: False
Position: named
Default value: None
Accept pipeline input: False
Accept wildcard characters: False
```

### CommonParameters
This cmdlet supports the common parameters: -Debug, -ErrorAction, -ErrorVariable, -InformationAction, -InformationVariable, -OutVariable, -OutBuffer, -PipelineVariable, -Verbose, -WarningAction, and -WarningVariable. For more information, see [about_CommonParameters](http://go.microsoft.com/fwlink/?LinkID=113216).

## INPUTS

- `System.String[]`

## OUTPUTS

- `DomainDetective.Views.CertificateRenewalInfo`

## RELATED LINKS

- None
