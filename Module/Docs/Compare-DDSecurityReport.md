---
external help file: DomainDetective-help.xml
Module Name: DomainDetective
online version: https://github.com/EvotecIT/DomainDetective
schema: 2.0.0
---
# Compare-DDSecurityReport
## SYNOPSIS
Shows what changed between two JSON security reports.

## SYNTAX
### __AllParameterSets
```powershell
Compare-DDSecurityReport [-PreviousPath] <string> [-CurrentPath] <string> [-Show] [<CommonParameters>]
```

## DESCRIPTION
Compares every check of the domains both reports cover and returns one object per changed check, with the most
important first. A check that could not run is reported as not known, never as fixed or broken.

Create the reports with Export-DDSecurityReport -ExportFormat Json.

## EXAMPLES

### EXAMPLE 1
```powershell
PS> Compare-DDSecurityReport -PreviousPath .\last-week.json -CurrentPath .\today.json | Where-Object Direction -eq 'Worse'
```

Returns the checks that are in a worse state, such as a DMARC policy that went from reject to none.

### EXAMPLE 2
```powershell
PS> Compare-DDSecurityReport -PreviousPath .\last-week.json -CurrentPath .\today.json -Show
```

Draws the scores and the changes instead of returning objects.

## PARAMETERS

### -CurrentPath
Later JSON report.

```yaml
Type: String
Parameter Sets: __AllParameterSets
Aliases: None
Possible values:

Required: True
Position: 1
Default value: None
Accept pipeline input: False
Accept wildcard characters: False
```

### -PreviousPath
Earlier JSON report.

```yaml
Type: String
Parameter Sets: __AllParameterSets
Aliases: None
Possible values:

Required: True
Position: 0
Default value: None
Accept pipeline input: False
Accept wildcard characters: False
```

### -Show
Draws the changes in the terminal instead of returning objects.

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

### CommonParameters
This cmdlet supports the common parameters: -Debug, -ErrorAction, -ErrorVariable, -InformationAction, -InformationVariable, -OutVariable, -OutBuffer, -PipelineVariable, -Verbose, -WarningAction, and -WarningVariable. For more information, see [about_CommonParameters](http://go.microsoft.com/fwlink/?LinkID=113216).

## INPUTS

- `None`

## OUTPUTS

- `DomainDetective.Reports.CheckChange`

## RELATED LINKS

- None
