---
external help file: DomainDetective-help.xml
Module Name: DomainDetective
online version: https://github.com/EvotecIT/DomainDetective
schema: 2.0.0
---
# Invoke-DDDomainWizard
## SYNOPSIS
Asks what to check and shows the result.

## SYNTAX
### __AllParameterSets
```powershell
Invoke-DDDomainWizard [<CommonParameters>]
```

## DESCRIPTION
Asks for the domains, the checks and what to return. The report is the same one Show-DDSecurityReport draws.

## EXAMPLES

### EXAMPLE 1
```powershell
Invoke-DDDomainWizard
```


## PARAMETERS

### CommonParameters
This cmdlet supports the common parameters: -Debug, -ErrorAction, -ErrorVariable, -InformationAction, -InformationVariable, -OutVariable, -OutBuffer, -PipelineVariable, -Verbose, -WarningAction, and -WarningVariable. For more information, see [about_CommonParameters](http://go.microsoft.com/fwlink/?LinkID=113216).

## INPUTS

- `None`

## OUTPUTS

- `DomainDetective.DomainSummary`
- `DomainDetective.DomainHealthCheck`
- `System.String`

## RELATED LINKS

- None
