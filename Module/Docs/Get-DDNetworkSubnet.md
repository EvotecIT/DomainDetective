---
external help file: DomainDetective-help.xml
Module Name: DomainDetective
online version: https://github.com/EvotecIT/DomainDetective
schema: 2.0.0
---
# Get-DDNetworkSubnet
## SYNOPSIS
Shows the masks, usable addresses, size and scope of IPv4 and IPv6 subnets.

## SYNTAX
### __AllParameterSets
```powershell
Get-DDNetworkSubnet [-Subnet] <string[]> [<CommonParameters>]
```

## DESCRIPTION
Part of the DomainDetective project. No network lookups are made.

## EXAMPLES

### EXAMPLE 1
```powershell
Get-DDNetworkSubnet -Subnet '192.168.1.77/26'
```


### EXAMPLE 2
```powershell
Get-DDNetworkSubnet -Subnet '10.20.30.40 255.255.240.0'
```


### EXAMPLE 3
```powershell
'2001:db8:10::/48' | Get-DDNetworkSubnet
```


## PARAMETERS

### -Subnet
Subnets in CIDR notation, addresses with a subnet mask, or single addresses.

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
