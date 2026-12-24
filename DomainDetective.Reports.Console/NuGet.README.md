# DomainDetective.Reports.Console

`DomainDetective.Reports.Console` draws a `DomainDetective` assessment in the terminal: the score, what to fix first,
every check by area, the SPF includes that use up DNS lookups, and the days left on certificates.

```csharp
DomainAssessmentReport report = DomainAssessmentBuilder.Build(views);
Terminal.Write(AssessmentConsoleReport.Build(report));
```

The layout follows the terminal width. Redirected output and terminals without colour get plain text.
