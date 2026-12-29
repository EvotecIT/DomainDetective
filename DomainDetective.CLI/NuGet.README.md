# DomainDetective command line

Checks the DNS, email, web and certificate security of a domain, on Windows, Linux and macOS.

```bash
dotnet tool install -g DomainDetective.CLI
```

Then run:

```bash
domaindetective                                   # guided scan
domaindetective check example.com                 # report with a score and what to fix first
domaindetective check example.com --checks SPF,DKIM,DMARC
domaindetective check example.com --json          # for scripts and CI jobs
domaindetective report example.com --format html  # also word, pdf, excel and markdown
domaindetective --help
```

The tool needs .NET 10. Downloads that need nothing else installed are on the
[downloads page](https://domaindetective.dev/downloads/).

The exit code is 0 when the command finished, 1 when something failed, 2 for a mistake in the command line and 130 when
it was canceled.

[Command line guide](https://domaindetective.dev/docs/cli-usage/) · [Source and issues](https://github.com/EvotecIT/DomainDetective)
