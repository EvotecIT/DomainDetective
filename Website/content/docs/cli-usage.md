---
title: CLI Guide
description: Use the DomainDetective CLI for scripted checks, automation, and batch workflows.
slug: cli-usage
collection: docs
layout: docs
---

## Installation

```bash
dotnet tool install -g DomainDetective.CLI
```

This needs the .NET 10 SDK. Without it, use a [zip download](/downloads/#command-line-downloads) for Windows, Linux or macOS and run `domaindetective` from the unpacked folder.

## Basic Usage

```bash
# Check a domain
domaindetective check example.com

# Specific checks
domaindetective check example.com --checks SPF,DMARC,DKIM

# Summarize the default check set
domaindetective check example.com --summary
```

## Focused Commands

```bash
# RDAP registration details
domaindetective TestRDAP example.com

# DNS propagation snapshot
domaindetective DnsPropagation --domain example.com --record-type A

# Certificate inventory capture
domaindetective cert-inventory-capture example.com --include-ct-subdomains
```

## Output Formats

```bash
# JSON output
domaindetective check example.com --json

# Multiple domains
domaindetective check example.com contoso.com --summary
```

`check` shows a report with the score, what to fix first and every check by area. Use `--summary` for one line per
check, `--details` for everything collected, `--browse` to look through the checks in the terminal and `--json` for one JSON document per domain.

Results go to standard output; errors, warnings and progress go to standard error. The exit code is 0 for success, 1 for
failure, 2 for a mistake in the command, such as an unknown option or check, and 130 when canceled.
