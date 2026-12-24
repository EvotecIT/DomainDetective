# Contributing

## Branch and Pull Request Flow

Create a feature branch for repository changes and open a pull request against `master`.
Do not push directly to `master` unless the repository owner explicitly asks for a direct push for that specific change.
Keep pull requests ready for automated CI checks and Claude/Codex review before merge.

## Local Validation

Use the commands below before opening a pull request.

### General .NET changes

```powershell
dotnet test ./DomainDetective.Tests/DomainDetective.Tests.csproj --configuration Release --framework net10.0
dotnet test ./DomainDetective.CLI.Tests/DomainDetective.CLI.Tests.csproj --configuration Release --framework net10.0
```

### Public API changes

Other projects build on `DomainDetective`, `DomainDetective.Reports` and `DomainDetective.CtSql`. CI compares their public
API with the base branch and fails when a type or member is removed or changed. New ones are fine. Run the same check with:

```powershell
./Build/Test-ApiCompatibility.ps1
```

Keep the old member where you can. Mark an intended break with `!` in the pull request title, for example
`feat(core)!: ...`, and describe it in the changelog.

The assessment JSON is stored by other tools. `DomainDetective.Tests/Data/Contracts/domain-assessment.json` is a stored
result that must stay readable: don't edit it to make a test pass.

### Website and online tools changes

Run these when a change affects the public site, Blazor tools app, navigation, wording, or GitHub Pages/static behavior.

```powershell
dotnet test ./DomainDetective.Website.Tests/DomainDetective.Website.Tests.csproj --configuration Release --framework net10.0
dotnet build ./DomainDetective.Website/DomainDetective.Website.csproj
pwsh ./Website/build.ps1 -Fast
```

## Website Projects

- `Website` contains the static marketing/docs/API site
- `DomainDetective.Website` contains the Blazor WebAssembly tools app
- `DomainDetective.Toolbox` contains the shared website/tooling components
- `DomainDetective.Website.Tests` contains helper, component, page, and layout regression tests for the website experience

## CI Workflows

- `.github/workflows/dotnet-tests.yml` checks the public API, runs the .NET test matrix and includes `DomainDetective.Website.Tests` on the `net10.0` lane
- `.github/workflows/website-ci.yml` runs website regression tests before the PowerForge website build on pull requests
- `.github/workflows/deploy-website.yml` deploys the website and also reacts to `DomainDetective.Website/**` and `DomainDetective.Toolbox/**` changes

## Website Trigger Paths

Website-related CI is triggered by changes in:

- `Website/**`
- `DomainDetective.Website/**`
- `DomainDetective.Toolbox/**`
- `DomainDetective.Website.Tests/**`

## Notes

- A static-only deployment such as GitHub Pages does not provide `/tool-api`
- Production-style hosted tool checks should be validated through `DomainDetective.OnlineHost`
