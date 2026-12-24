---
external help file: DomainDetective-help.xml
Module Name: DomainDetective
online version: https://github.com/EvotecIT/DomainDetective
schema: 2.0.0
---
# Merge-DDNetworkSubnet
## SYNOPSIS
Merges subnets, addresses and ranges into the fewest subnets that cover the same addresses.

## SYNTAX
### __AllParameterSets
```powershell
Merge-DDNetworkSubnet [-Subnet] <string[]> [<CommonParameters>]
```

## DESCRIPTION
Part of the DomainDetective project. Useful for shortening SPF records, firewall rules and allow lists.

## EXAMPLES

### EXAMPLE 1
```powershell
Merge-DDNetworkSubnet -Subnet '10.0.0.0/25', '10.0.0.128/25', '10.0.0.7'
```


### EXAMPLE 2
```powershell
'192.0.2.10 - 192.0.2.20' | Merge-DDNetworkSubnet
```


### EXAMPLE 3
```powershell
(Get-DDDomainFlattenedSpfIp -DomainName 'example.com').UniqueIps | Merge-DDNetworkSubnet
```


## PARAMETERS

### -Subnet
Subnets, addresses, or ranges written as "first - last".

```yaml
Type: String[]
Parameter Sets: __AllParameterSets
Aliases: None
Possible values:

Required: True
Position: 0
Default value: None
Accept pipeline input: True (ByValue, ByPropertyName)
Accept wildcard characters: False
```

### CommonParameters
This cmdlet supports the common parameters: -Debug, -ErrorAction, -ErrorVariable, -InformationAction, -InformationVariable, -OutVariable, -OutBuffer, -PipelineVariable, -Verbose, -WarningAction, and -WarningVariable. For more information, see [about_CommonParameters](http://go.microsoft.com/fwlink/?LinkID=113216).

## INPUTS

- `System.String[]`

## OUTPUTS

- `DomainDetective.Network.IpSubnetInfo`

## RELATED LINKS

- None
