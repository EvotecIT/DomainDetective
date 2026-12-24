---
external help file: DomainDetective-help.xml
Module Name: DomainDetective
online version: https://github.com/EvotecIT/DomainDetective
schema: 2.0.0
---
# Test-DDNetworkSubnet
## SYNOPSIS
Tests whether addresses or whole subnets lie inside any of the given subnets.

## SYNTAX
### __AllParameterSets
```powershell
Test-DDNetworkSubnet [-Address] <string[]> [-Subnet] <string[]> [-Quiet] [<CommonParameters>]
```

## DESCRIPTION
Part of the DomainDetective project. No network lookups are made.

## EXAMPLES

### EXAMPLE 1
```powershell
Test-DDNetworkSubnet -Address '10.1.2.3' -Subnet '10.0.0.0/8', '10.1.0.0/16', '192.168.0.0/16'
```


### EXAMPLE 2
```powershell
'2001:db8::1', '2001:db9::1' | Where-Object { -not (Test-DDNetworkSubnet -Address $_ -Subnet '2001:db8::/32' -Quiet) }
```


## PARAMETERS

### -Address
Addresses or subnets to look for.

```yaml
Type: String[]
Parameter Sets: __AllParameterSets
Aliases: None
Possible values:

Required: True
Position: 0
Default value: None
Accept pipeline input: True (ByValue)
Accept wildcard characters: False
```

### -Quiet
Returns only true or false for each address.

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

### -Subnet
Subnets to look in.

```yaml
Type: String[]
Parameter Sets: __AllParameterSets
Aliases: None
Possible values:

Required: True
Position: 1
Default value: None
Accept pipeline input: False
Accept wildcard characters: False
```

### CommonParameters
This cmdlet supports the common parameters: -Debug, -ErrorAction, -ErrorVariable, -InformationAction, -InformationVariable, -OutVariable, -OutBuffer, -PipelineVariable, -Verbose, -WarningAction, and -WarningVariable. For more information, see [about_CommonParameters](http://go.microsoft.com/fwlink/?LinkID=113216).

## INPUTS

- `System.String[]`

## OUTPUTS

- `DomainDetective.Network.IpSubnetMatch`
- `System.Boolean`

## RELATED LINKS

- None
