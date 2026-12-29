# DomainDetective CLI

An interactive command-line tool for comprehensive domain analysis and health checking.

## Guided scan

Run the CLI without arguments, or `wizard --interactive`, to be asked what to scan: the domain, how much to check
(quick, standard, full or checks you pick) and where the results go. `wizard --domain example.com` runs the same scan
without questions. Redirected or scripted runs without arguments show the help instead.

## Results and messages

- `check` and `wizard` show a report: the score, what to fix first and every check by area. `Show-DDSecurityReport` in
  the PowerShell module draws the same one.
- `check --summary` prints one line per check, `--details` everything each check collected, `--browse` opens the report to look around in and `--json` one JSON
  document per domain.
- Results go to standard output. Errors, warnings and progress go to standard error, so redirected output holds only results.

| Exit code | Meaning |
| --- | --- |
| 0 | The command finished |
| 1 | The command, or part of it, failed |
| 2 | The command line has a mistake, such as an unknown option or check |
| 130 | Canceled |

## Usage

Install it as a .NET tool, or unpack a [zip download](https://domaindetective.dev/downloads/) that needs no .NET:

```bash
dotnet tool install -g DomainDetective.CLI
domaindetective check example.com
```

From source, replace `domaindetective` with `dotnet run --project DomainDetective.CLI --`.

### Guided scan
```bash
domaindetective
```

### Command Line Mode
For direct command execution:

```bash
# Quick domain check
domaindetective check example.com

# Output as JSON
domaindetective check example.com --json

# Check specific tests
domaindetective check example.com --checks SPF,DKIM,DMARC

# Desired State (custom baseline)
domaindetective DesiredState example.com --desired-state ./desired-state.json

# Desired State with best-practice gaps + export
domaindetective DesiredState example.com --desired-state ./desired-state.json --mode BestPracticesForUnspecified --format html --open

# Include additional checks
domaindetective check example.com --check-http --check-takeover

# Analyze email headers
domaindetective AnalyzeMessageHeader --file headers.txt

# Check DNS propagation
domaindetective DnsPropagation --domain example.com --record-type A

# WHOIS lookup
domaindetective Whois example.com
```

## Building from Source

```bash
# Restore dependencies
dotnet restore

# Build the project
dotnet build DomainDetective.CLI/DomainDetective.CLI.csproj

# Run the CLI
dotnet run --project DomainDetective.CLI --

# Publish an app folder
dotnet publish DomainDetective.CLI/DomainDetective.CLI.csproj -c Release -o ./artifacts/cli
```

Build the zip downloads for every platform into `Artifacts/CLI`. They are signed unless `-Sign:$false` is given:

```powershell
./Build/Publish-CLI.ps1 -Sign:$false
```

## Requirements

- .NET 10 SDK for the .NET tool; the zip downloads include .NET
- Internet connection for DNS queries and web checks
- Administrator privileges may be required for some port scanning features

## Examples

### Batch Processing
```bash
# Check multiple domains
domaindetective check example.com example.net example.org

# Export results to JSON
domaindetective check example.com --json > results.json
```

### Word and PDF reports

`GenerateReport` (alias `report`) and `DesiredState` accept `html`, `word`, `pdf`, `excel`, `markdown`,
`markdownhtml` and `json`. Repeat `--format` or separate values with commas. Duplicates are removed while
preserving the requested order. Unknown formats fail before analysis.

```bash
domaindetective GenerateReport example.com --format word,pdf --output ./Reports/assessment.docx
domaindetective report example.com --format html --format pdf --theme dark --output ./Reports/assessment.html
domaindetective DesiredState example.com --desired-state ./desired-state.json --format word --format pdf --output ./Reports/baseline.docx
```

All formats use one assessment model; Word and PDF share one document build. A file supplied to `--output`
provides the base name and each format receives its own extension. GenerateReport writes its scan artifacts
once. The command returns failure if any requested report fails, while successful reports remain available.
In a multi-format batch, MarkdownHtml uses `<base>.markdown.html` with a `<base>.markdown.md` sidecar,
leaving `<base>.html` and `<base>.md` for HTML and Markdown. Single-format filenames are unchanged.

The default output is HTML. `--theme system|light|dark` applies to HTML, including HTML in a combined export;
other combinations require the default `system`. Only `--template default` is supported. Assessment reports
always include technical details and recommendations. There is no separate PDF switch.

## Contributing

The CLI is part of the DomainDetective project. For issues or feature requests, please visit the project repository.
