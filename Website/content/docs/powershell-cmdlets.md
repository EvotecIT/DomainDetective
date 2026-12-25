---
title: PowerShell Guide
description: Use DomainDetective from PowerShell for automation, inspection, and domain workflows.
slug: powershell-cmdlets
collection: docs
layout: docs
---

## Installation

```powershell
Install-Module DomainDetective -Scope CurrentUser
```

## Basic Usage

```powershell
Import-Module DomainDetective

# Run a comprehensive domain health check
$check = Test-DDDomainOverallHealth -DomainName "example.com"

# View specific results
$check.Raw.SpfAnalysis
$check.Raw.DmarcAnalysis
$check.Raw.MXAnalysis
$check.Raw.DnsSecAnalysis
```

## Individual Checks

```powershell
# SPF
$check = Test-DDDomainOverallHealth -DomainName "example.com" -HealthCheckType SPF

# DKIM with selectors
$check = Test-DDDomainOverallHealth -DomainName "example.com" -HealthCheckType DKIM -DkimSelectors "default", "selector1"

# DNSSEC
$check = Test-DDDomainOverallHealth -DomainName "example.com" -HealthCheckType DNSSEC
```

## Batch Analysis

```powershell
$domains = "example.com", "contoso.com", "evotec.xyz"
$results = $domains | ForEach-Object {
    Test-DDDomainOverallHealth -DomainName $_ -HealthCheckType SPF, DMARC
}
$results | Format-Table Subject, ErrorCount, WarningCount
```

## API Reference

See the [full PowerShell API reference](/api/powershell/) for generated cmdlet and type documentation.
