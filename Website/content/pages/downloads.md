---
title: Install DomainDetective
description: Pick the surface that fits your work. Every one runs the same DomainDetective engine.
slug: downloads
collection: pages
layout: downloads
---

## Command line downloads

Each zip holds the complete command line, .NET included. Unpack it and run `domaindetective`.

| System | Intel and AMD (x64) | Arm (arm64) |
|---|---|---|
| Windows | [win-x64.zip](https://github.com/EvotecIT/DomainDetective/releases/latest/download/DomainDetective.CLI-win-x64.zip) | [win-arm64.zip](https://github.com/EvotecIT/DomainDetective/releases/latest/download/DomainDetective.CLI-win-arm64.zip) |
| Linux | [linux-x64.zip](https://github.com/EvotecIT/DomainDetective/releases/latest/download/DomainDetective.CLI-linux-x64.zip) | [linux-arm64.zip](https://github.com/EvotecIT/DomainDetective/releases/latest/download/DomainDetective.CLI-linux-arm64.zip) |
| macOS | [osx-x64.zip](https://github.com/EvotecIT/DomainDetective/releases/latest/download/DomainDetective.CLI-osx-x64.zip) | [osx-arm64.zip](https://github.com/EvotecIT/DomainDetective/releases/latest/download/DomainDetective.CLI-osx-arm64.zip) (Apple silicon) |

The Windows program is signed by Evotec. The macOS program isn't notarized, so macOS blocks it after a download in the browser. Allow it once:

```bash
xattr -d com.apple.quarantine domaindetective
```

[Checksums](https://github.com/EvotecIT/DomainDetective/releases/latest/download/DomainDetective.CLI-SHA256SUMS.txt) and [every release](https://github.com/EvotecIT/DomainDetective/releases) are on GitHub.

## Requirements

- **.NET Library**: .NET 10.0+ or .NET Framework 4.7.2+
- **PowerShell Module**: Windows PowerShell 5.1 or PowerShell 7.6+
- **CLI**: .NET 10 SDK for the .NET tool, nothing for the zip downloads
- **Browser Tools**: Any modern browser with JavaScript enabled

## Build from source

DomainDetective is MIT licensed. Clone the repository to build the library, PowerShell module and CLI yourself, or to contribute a fix.

```bash
git clone https://github.com/EvotecIT/DomainDetective.git
cd DomainDetective
dotnet build DomainDetective.sln -c Release
```

## Related DNS client package

If you only need direct DNS querying instead of full DomainDetective analysis, use DnsClientX:

```bash
dotnet add package DnsClientX
```

```powershell
Install-Module DnsClientX -Scope CurrentUser
```

- [DnsClientX product page](/dnsclientx/)
- [DnsClientX .NET API](/api/dnsclientx/)
- [DnsClientX PowerShell API](/api/dnsclientx-powershell/)
