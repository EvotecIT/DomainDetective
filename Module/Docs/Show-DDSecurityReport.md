---
external help file: DomainDetective-help.xml
Module Name: DomainDetective
online version: https://github.com/EvotecIT/DomainDetective
schema: 2.0.0
---
# Show-DDSecurityReport
## SYNOPSIS
Shows an assessment in the terminal from pipeline view objects.

## SYNTAX
### __AllParameterSets
```powershell
Show-DDSecurityReport [-InputObject] <Object> [-Title <string>] [-FixFirstCount <int>] [-Browse] [<CommonParameters>]
```

## DESCRIPTION
Draws the score, what to fix first, every check by area, the SPF includes that use up DNS lookups and the days
left on certificates. The layout follows the terminal width.

Nothing is written to the pipeline. Use Export-DDSecurityReport for a file.

## EXAMPLES

### EXAMPLE 1
```powershell
PS> Test-DDDomainOverallHealth -DomainName 'example.com' | Show-DDSecurityReport
```

Runs the default checks and draws one report for the domain.

### EXAMPLE 2
```powershell
PS> $views = Test-DDEmailSpfRecord -DomainName 'contoso.com', 'fabrikam.com'
$views += Test-DDEmailDmarcRecord -DomainName 'contoso.com', 'fabrikam.com'
$views | Show-DDSecurityReport -FixFirstCount 3
```

Starts with a table of both domains, followed by a report for each.

## PARAMETERS

### -Browse
Needs a terminal. The report is written as usual when input or output is redirected.

```yaml
Type: SwitchParameter
Parameter Sets: __AllParameterSets
Aliases: None
Possible values:

Required: False
Position: named
Default value: None
Accept pipeline input: False
Accept wildcard characters: False
```

### -FixFirstCount
Every check is still listed by area.

```yaml
Type: Int32
Parameter Sets: __AllParameterSets
Aliases: None
Possible values:

Required: False
Position: named
Default value: None
Accept pipeline input: False
Accept wildcard characters: False
```

### -InputObject
Accepts the output of Test-DDDomainOverallHealth and of the individual Test-DD cmdlets.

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

### -Title
Report title, shown when the results cover several domains.

```yaml
Type: String
Parameter Sets: __AllParameterSets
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
