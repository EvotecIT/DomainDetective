<#
.SYNOPSIS
Builds the command-line downloads for Windows, Linux and macOS.
.DESCRIPTION
Writes one zip for each platform, their checksums and the winget manifests to Artifacts/CLI. With -Publish the zips and
checksums are added to the GitHub release of that version, which Module/Build/Build-Module.ps1 creates.
.EXAMPLE
./Build/Publish-CLI.ps1 -Plan
.EXAMPLE
./Build/Publish-CLI.ps1 -Sign:$false
.EXAMPLE
./Build/Publish-CLI.ps1 -Publish
#>
[CmdletBinding()]
param(
    [string] $Version,
    [bool] $Sign = $true,
    [string] $GitHubApiKeyPath = 'C:\Support\Important\GitHubAPI.txt',
    [switch] $Plan,
    [switch] $Publish
)

$ErrorActionPreference = 'Stop'
Import-Module PSPublishModule -MinimumVersion '3.0.211' -Force -ErrorAction Stop

if ($Publish -and -not $Sign) {
    throw 'Only signed downloads can be published.'
}
if (-not $Version) {
    $Version = (Import-PowerShellDataFile -Path (Join-Path $PSScriptRoot '../Module/DomainDetective.psd1')).ModuleVersion
}

$parameters = @{
    ConfigPath     = Join-Path $PSScriptRoot 'cli.release.json'
    ToolsOnly      = $true
    ReleaseVersion = $Version
    Plan           = $Plan
    ExitCode       = $true
}
if (-not $Sign) {
    # Passing true would also request a Windows signature for the Linux and macOS programs
    $parameters.Sign = $false
}
$release = Invoke-PowerForgeRelease @parameters
if ($Plan -or -not $Publish) {
    return $release
}

# The complete checksum list also covers build records that stay local
$output = Join-Path $PSScriptRoot '../Artifacts/CLI'
$checksums = Join-Path $output 'GitHub/DomainDetective.CLI-SHA256SUMS.txt'
Get-Content -LiteralPath (Join-Path $output 'SHA256SUMS.txt') | Where-Object { $_ -like '*.zip' } | Set-Content -LiteralPath $checksums

$gitHubRelease = @{
    GitHubUsername                 = 'EvotecIT'
    GitHubRepositoryName           = 'DomainDetective'
    GitHubAccessToken              = (Get-Content -LiteralPath $GitHubApiKeyPath -Raw).Trim()
    TagName                        = "DomainDetective-v$Version"
    ReuseExistingReleaseOnConflict = $true
    AssetFilePaths                 = (Get-ChildItem -Path (Join-Path $output 'GitHub') -File).FullName
}
Send-GitHubRelease @gitHubRelease
