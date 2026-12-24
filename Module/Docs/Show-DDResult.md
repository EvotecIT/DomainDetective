---
external help file: DomainDetective-help.xml
Module Name: DomainDetective
online version: https://github.com/EvotecIT/DomainDetective
schema: 2.0.0
---
# Show-DDResult
## SYNOPSIS
Shows one result as a view in the terminal.

## SYNTAX
### __AllParameterSets
```powershell
Show-DDResult [-InputObject] <Object> [<CommonParameters>]
```

## DESCRIPTION
Draws the result of any check with its evidence, and has views of their own for certificate inventory, DNS
propagation, baselines, registration data, message headers, DMARC failure reports, SPF server and email address
results. The layout follows the terminal width.

Nothing is written to the pipeline. Use Show-DDSecurityReport to see all checks of a domain in one report.

## EXAMPLES

### EXAMPLE 1
```powershell
PS> Get-DDCertificateInventoryRisk | Show-DDResult
```

Draws severity, the reasons behind it and the endpoints to look at first.

### EXAMPLE 2
```powershell
PS> Test-DDDnsPropagation -DomainName 'example.com' -RecordType A | Show-DDResult
```

Draws how many servers agree, what the others answer and which countries differ.

### EXAMPLE 3
```powershell
PS> Test-DDRpki -DomainName 'example.com' | Show-DDResult
```

Draws the verdict, what to do about it and the evidence.

## PARAMETERS

### -InputObject
Result to show.

```yaml
Type: Object
Parameter Sets: __AllParameterSets
Aliases: None
Possible values:

Required: True
Position: 0
Default value: None
Accept pipeline input: True (ByValue)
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
