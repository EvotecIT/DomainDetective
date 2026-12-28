---
external help file: DomainDetective-help.xml
Module Name: DomainDetective
online version: https://github.com/EvotecIT/DomainDetective
schema: 2.0.0
---
# Export-DDSecurityReport
## SYNOPSIS
Exports an assessment as Word, PDF, HTML, Excel, JSON or Markdown from pipeline view objects.

## SYNTAX
### Default (Default)
```powershell
Export-DDSecurityReport [[-InputObject] <Object>] [-Scope <ReportScope>] [-ShowInfoFindings] [-ProviderHelpPreset <string>] [-ProviderHelpOptions <hashtable>] [-Title <string>] [-Subject <string>] [-Category <string>] [-Keywords <string>] [-Creator <string>] [-HtmlProfile <string>] [-ExcelProfile <string>] [-DomainOrder <string>] [-SectionOrderMode <string>] [-SectionOrder <string[]>] [-SummaryColumnCap <Int32>] [-ExportFormat <ReportFormat[]>] [-ExportPath <string>] [-OpenInBrowser] [-ExportArtifacts] [-ArtifactsDirectory <string>] [-DisableParallel] [-ThrottleLimit <Int32>] [-MaxParallelism <Int32>] [-DnsParallelism <Int32>] [-DnsEndpoints <DnsEndpoint[]>] [-MultiResolverStrategy <MultiResolverStrategy>] [-MultiResolverMaxParallelism <Int32>] [<CommonParameters>]
```

### Inline
```powershell
Export-DDSecurityReport [[-Compose] <scriptblock>] [[-InputObject] <Object>] [-Scope <ReportScope>] [-ShowInfoFindings] [-ProviderHelpPreset <string>] [-ProviderHelpOptions <hashtable>] [-Title <string>] [-Subject <string>] [-Category <string>] [-Keywords <string>] [-Creator <string>] [-HtmlProfile <string>] [-ExcelProfile <string>] [-DomainOrder <string>] [-SectionOrderMode <string>] [-SectionOrder <string[]>] [-SummaryColumnCap <Int32>] [-ExportFormat <ReportFormat[]>] [-ExportPath <string>] [-OpenInBrowser] [-ExportArtifacts] [-ArtifactsDirectory <string>] [-DisableParallel] [-ThrottleLimit <Int32>] [-MaxParallelism <Int32>] [-DnsParallelism <Int32>] [-DnsEndpoints <DnsEndpoint[]>] [-MultiResolverStrategy <MultiResolverStrategy>] [-MultiResolverMaxParallelism <Int32>] [<CommonParameters>]
```

## DESCRIPTION
Pipe outputs from existing cmdlets to build one report without duplicating rendering logic.

Assessment exports use a fixed layout. Nondefault scope, narrative placement, section ordering, Excel profile,
provider-help, metadata (except Title), branding and watermark overrides are rejected before composition. Use
Scope Normal, canonical sections, Excel Workbook and Standard provider help. Title, DomainOrder and ShowInfoFindings are supported.

## EXAMPLES

### EXAMPLE 1
```powershell
Test-DDEmailSpfRecord -DomainName contoso.com, fabrikam.com |
Test-DDEmailDmarcRecord -DomainName contoso.com, fabrikam.com |
Export-DDSecurityReport -ExportFormat Word -ExportPath ".\\Reports" -OpenReport
```


### EXAMPLE 2
```powershell
PS> $views | Export-DDSecurityReport -ExportFormat Word,Pdf,Html -ExportPath './Reports/assessment.docx'
```

The formats use one set of collected results. Word and PDF share one paper document; sibling files use the matching extensions.

### EXAMPLE 3
```powershell
Export-DDSecurityReport -ExportFormat Markdown -ExportPath ".\\Reports" {
  Test-DDEmailSpfRecord  -DomainName contoso.com,fabrikam.com
  Test-DDEmailDkimRecord -DomainName contoso.com,fabrikam.com
  Test-DDEmailDmarcRecord -DomainName contoso.com,fabrikam.com
}
```


### EXAMPLE 4
```powershell
$views = Test-DDEmailSpfRecord -DomainName contoso.com,fabrikam.com
$views | Export-DDSecurityReport -ExportFormat Markdown -ExportPath ".\\Reports" {
  Test-DDEmailDmarcRecord -DomainName contoso.com,fabrikam.com
}
```


### EXAMPLE 5
```powershell
Export-DDSecurityReport -ExportFormat Html -ExportPath ".\\Reports" -DomainOrder Input {
  Test-DDEmailSpfRecord   -DomainName contoso.com,fabrikam.com
  Test-DDEmailDmarcRecord -DomainName contoso.com,fabrikam.com
}
```


## PARAMETERS

### -ArtifactsDirectory
Destination directory for artifacts. Used only by Test-DDDomainOverallHealth.

```yaml
Type: String
Parameter Sets: Default, Inline
Aliases: ArtifactsPath
Possible values:

Required: False
Position: named
Default value: None
Accept pipeline input: False
Accept wildcard characters: False
```

### -Category
Assessment exports reject nondefault values for this legacy setting.

```yaml
Type: String
Parameter Sets: Default, Inline
Aliases: None
Possible values:

Required: False
Position: named
Default value: None
Accept pipeline input: False
Accept wildcard characters: False
```

### -Compose
Optional script block executed to produce additional input objects for composition (inline mode).

Example:

Export-DDSecurityReport -ExportFormat Word -ExportPath .\Reports {
Test-DDEmailSpfRecord -DomainName contoso.com
Test-DDDnsBlacklist -NameOrIpAddress 203.0.113.5
}

```yaml
Type: ScriptBlock
Parameter Sets: Inline
Aliases: None
Possible values:

Required: False
Position: 0
Default value: None
Accept pipeline input: False
Accept wildcard characters: False
```

### -Creator
Assessment exports reject nondefault values for this legacy setting.

```yaml
Type: String
Parameter Sets: Default, Inline
Aliases: None
Possible values:

Required: False
Position: named
Default value: None
Accept pipeline input: False
Accept wildcard characters: False
```

### -DisableParallel
Disable parallel execution for cmdlet-level work.

```yaml
Type: SwitchParameter
Parameter Sets: Default, Inline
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
Parameter Sets: Default, Inline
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
Parameter Sets: Default, Inline
Aliases: None
Possible values:

Required: False
Position: named
Default value: None
Accept pipeline input: False
Accept wildcard characters: False
```

### -DomainOrder
Controls how domains are ordered in the output.

Alphabetical sorts domains A→Z. Input preserves first-seen order from the input
stream/inline composition.

```yaml
Type: String
Parameter Sets: Default, Inline
Aliases: None
Possible values: Alphabetical, Input

Required: False
Position: named
Default value: None
Accept pipeline input: False
Accept wildcard characters: False
```

### -ExcelProfile
Choose the Excel presentation profile.

Workbook exports assessment sheets for analysis and filtering. The retired Dashboard profile is rejected.

```yaml
Type: String
Parameter Sets: Default, Inline
Aliases: None
Possible values: Workbook, Dashboard

Required: False
Position: named
Default value: None
Accept pipeline input: False
Accept wildcard characters: False
```

### -ExportArtifacts
Emit artifacts (scan.json, metrics.json, progress.jsonl). Only Test-DDDomainOverallHealth writes them.

```yaml
Type: SwitchParameter
Parameter Sets: Default, Inline
Aliases: Artifacts
Possible values:

Required: False
Position: named
Default value: None
Accept pipeline input: False
Accept wildcard characters: False
```

### -ExportFormat
Combine formats in one request, for example -ExportFormat Word,Pdf,Html. Word and PDF share the same paper report.

```yaml
Type: ReportFormat[]
Parameter Sets: Default, Inline
Aliases: Report
Possible values: Html, Json, Word, Pdf, Excel, Markdown, MarkdownHtml

Required: False
Position: named
Default value: None
Accept pipeline input: False
Accept wildcard characters: False
```

### -ExportPath
Output file or folder for export, relative to the current location. Results for several domains share a named file; in a folder most commands write one file per domain.

```yaml
Type: String
Parameter Sets: Default, Inline
Aliases: None
Possible values:

Required: False
Position: named
Default value: None
Accept pipeline input: False
Accept wildcard characters: False
```

### -HtmlProfile
Choose the HTML presentation profile.

Assessment (default) is a scored assessment report: a summary with what to fix first, coverage across
domains, and every check with findings, evidence and guidance. It works offline and follows the viewer's
light or dark theme. Document and Dashboard were retired; they remain accepted so existing
scripts keep working, and render the assessment report.

```yaml
Type: String
Parameter Sets: Default, Inline
Aliases: None
Possible values: Assessment, Document, Dashboard

Required: False
Position: named
Default value: None
Accept pipeline input: False
Accept wildcard characters: False
```

### -InputObject
Objects to compose (SPF/DKIM/DMARC/… view objects). Optional when using -Compose.

Accepts single objects or arrays; enumerables are flattened. If a ScriptBlock is supplied, it is invoked and its output is composed.

```yaml
Type: Object
Parameter Sets: Default, Inline
Aliases: None
Possible values:

Required: False
Position: 0
Default value: None
Accept pipeline input: True (ByValue)
Accept wildcard characters: False
```

### -Keywords
Assessment exports reject nondefault values for this legacy setting.

```yaml
Type: String
Parameter Sets: Default, Inline
Aliases: None
Possible values:

Required: False
Position: named
Default value: None
Accept pipeline input: False
Accept wildcard characters: False
```

### -MaxParallelism
Maximum concurrent health checks within a single domain run.

```yaml
Type: Int32
Parameter Sets: Default, Inline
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
Parameter Sets: Default, Inline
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
Parameter Sets: Default, Inline
Aliases: None
Possible values: FirstSuccess, FastestWins, SequentialFallback, RoundRobin, Random, Hedged

Required: False
Position: named
Default value: None
Accept pipeline input: False
Accept wildcard characters: False
```

### -OpenInBrowser
Open export in browser when applicable.

```yaml
Type: SwitchParameter
Parameter Sets: Default, Inline
Aliases: OpenReport
Possible values:

Required: False
Position: named
Default value: None
Accept pipeline input: False
Accept wildcard characters: False
```

### -ProviderHelpOptions
Optional overrides for the chosen ProviderHelpPreset. Provide as a hashtable.

Recognized keys: Under (array of section keys such as MX, SPF, DKIM, DMARC, BIMI, ARC),
Topics (array of topic names to order), ShowSummaries, ShowNotes,
ShowBadges, ShowVerified, IncludeRestricted, IncludeThirdParty,
and MaxProviders (integer limit).
Example: @{ Under = 'MX','SPF','DKIM'; ShowNotes = $true; MaxProviders = 10 }.

Assessment exports reject nondefault values for this legacy setting.

```yaml
Type: Hashtable
Parameter Sets: Default, Inline
Aliases: None
Possible values:

Required: False
Position: named
Default value: None
Accept pipeline input: False
Accept wildcard characters: False
```

### -ProviderHelpPreset
Controls how much provider reference material is embedded beneath each section (MX/SPF/DKIM/DMARC, etc.).

Presets: Off (no provider help), Minimal (only under MX, no summaries/notes),
Standard (balanced defaults), Detailed (enable all summaries/notes/verified/badges under all sections).
Use together with ProviderHelpOptions to fine-tune.

Assessment exports reject nondefault values for this legacy setting.

```yaml
Type: String
Parameter Sets: Default, Inline
Aliases: None
Possible values: Off, Minimal, Standard, Detailed

Required: False
Position: named
Default value: None
Accept pipeline input: False
Accept wildcard characters: False
```

### -Scope
Use Normal for the assessment layout. Minimal and Detailed are rejected.

```yaml
Type: ReportScope
Parameter Sets: Default, Inline
Aliases: None
Possible values: Minimal, Normal, Detailed

Required: False
Position: named
Default value: None
Accept pipeline input: False
Accept wildcard characters: False
```

### -SectionOrder
Explicit section order to use when SectionOrderMode is Custom.

Typical keys include: MX, SPF, DKIM, DMARC, ARC, BIMI, DNSBL, RPKI, NS, SOA, ZoneTransfer,
Wildcard, CAA, Classification, MTA-STS, TLS-RPT, DNSSEC, DANE. Values are normalized (e.g. "TLSRPT" → "TLS-RPT").

Assessment exports reject nondefault values for this legacy setting.

```yaml
Type: String[]
Parameter Sets: Default, Inline
Aliases: None
Possible values:

Required: False
Position: named
Default value: None
Accept pipeline input: False
Accept wildcard characters: False
```

### -SectionOrderMode
Controls section ordering within each domain.

Canonical uses the built-in order (e.g. MX, SPF, DKIM, DMARC, …), Input orders by
first appearance in your data, and Custom applies the explicit order from SectionOrder.

```yaml
Type: String
Parameter Sets: Default, Inline
Aliases: None
Possible values: Canonical, Input, Custom

Required: False
Position: named
Default value: None
Accept pipeline input: False
Accept wildcard characters: False
```

### -ShowInfoFindings
Include Info-level findings in sections when supported.

```yaml
Type: SwitchParameter
Parameter Sets: Default, Inline
Aliases: None
Possible values:

Required: False
Position: named
Default value: None
Accept pipeline input: False
Accept wildcard characters: False
```

### -Subject
Assessment exports reject nondefault values for this legacy setting.

```yaml
Type: String
Parameter Sets: Default, Inline
Aliases: None
Possible values:

Required: False
Position: named
Default value: None
Accept pipeline input: False
Accept wildcard characters: False
```

### -SummaryColumnCap
Assessment exports reject nondefault values for this legacy setting.

```yaml
Type: Int32
Parameter Sets: Default, Inline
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
Parameter Sets: Default, Inline
Aliases: None
Possible values:

Required: False
Position: named
Default value: None
Accept pipeline input: False
Accept wildcard characters: False
```

### -Title
Override document title for this export run.

```yaml
Type: String
Parameter Sets: Default, Inline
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

- `System.Object`

## OUTPUTS

- `None`

## RELATED LINKS

- None
