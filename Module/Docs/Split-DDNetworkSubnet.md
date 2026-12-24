---
external help file: DomainDetective-help.xml
Module Name: DomainDetective
online version: https://github.com/EvotecIT/DomainDetective
schema: 2.0.0
---
# Split-DDNetworkSubnet
## SYNOPSIS
Splits IPv4 and IPv6 subnets into smaller subnets of equal size.

## SYNTAX
### PrefixLength (Default)
```powershell
Split-DDNetworkSubnet [-Subnet] <string[]> [-PrefixLength] <int> [<CommonParameters>]
```

### Count
```powershell
Split-DDNetworkSubnet [-Subnet] <string[]> -Count <int> [<CommonParameters>]
```

## DESCRIPTION
Part of the DomainDetective project. Subnets are written one at a time, so very large splits can be cut short with Select-Object -First.

## EXAMPLES

### EXAMPLE 1
```powershell
Split-DDNetworkSubnet -Subnet '192.168.1.0/24' -PrefixLength 26
```


### EXAMPLE 2
```powershell
Split-DDNetworkSubnet -Subnet '10.0.0.0/16' -Count 5
```


### EXAMPLE 3
```powershell
Split-DDNetworkSubnet -Subnet '2001:db8::/32' -PrefixLength 64 | Select-Object -First 10
```


## PARAMETERS

### -Count
Number of subnets needed. It is rounded up to a power of two.

```yaml
Type: Int32
Parameter Sets: Count
Aliases: None
Possible values:

Required: True
Position: named
Default value: None
Accept pipeline input: False
Accept wildcard characters: False
```

### -PrefixLength
Prefix length of the resulting subnets.

```yaml
Type: Int32
Parameter Sets: PrefixLength
Aliases: None
Possible values:

Required: True
Position: 1
Default value: None
Accept pipeline input: False
Accept wildcard characters: False
```

### -Subnet
Subnets to split.

```yaml
Type: String[]
Parameter Sets: PrefixLength, Count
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
