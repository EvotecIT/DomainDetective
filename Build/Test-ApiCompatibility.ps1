<#
.SYNOPSIS
Finds public API changes that would break projects building on DomainDetective.

.DESCRIPTION
Builds the libraries at a base revision and in the current checkout, and compares their public API. New types and members
are fine. Removed or changed ones, including renamed parameters, are listed, and the script exits with code 1.

.PARAMETER BaseRevision
Revision to compare with. Defaults to origin/master.

.PARAMETER WorkDirectory
Folder for the base sources, the built libraries and the comparison tool. Defaults to a new folder below Artifacts, which is
removed at the end. Avoid paths that contain a symbolic link, such as the temp directory on macOS: NuGet then loses references.

.EXAMPLE
./Build/Test-ApiCompatibility.ps1
#>
[CmdletBinding()]
param(
    [string] $BaseRevision = 'origin/master',
    [string] $WorkDirectory
)
$ErrorActionPreference = 'Stop'
$ToolVersion = '10.0.405'
$Framework = 'net10.0'
# Library, and the project whose output holds it.
$Libraries = [ordered] @{
    'DomainDetective'         = 'DomainDetective.Reports'
    'DomainDetective.Reports' = 'DomainDetective.Reports'
    'DomainDetective.CtSql'   = 'DomainDetective.CtSql'
}
$Repository = Split-Path $PSScriptRoot -Parent

function Invoke-Native {
    param([string] $Command, [string[]] $Arguments)
    & $Command @Arguments | Out-Host
    if ($LASTEXITCODE -ne 0) {
        throw "$Command $($Arguments[0]) failed with exit code $LASTEXITCODE."
    }
}

$RemoveWorkDirectory = -not $WorkDirectory
if ($RemoveWorkDirectory) {
    $WorkDirectory = Join-Path (Join-Path $Repository 'Artifacts') "api-$([guid]::NewGuid().ToString('N'))"
}
$null = New-Item -ItemType Directory -Path $WorkDirectory -Force
$BaseSource = Join-Path $WorkDirectory 'base-source'
$BaseSourceAdded = $false
try {
    Invoke-Native git @('-C', $Repository, 'worktree', 'add', '--quiet', '--detach', $BaseSource, $BaseRevision)
    $BaseSourceAdded = $true
    $Sources = [ordered] @{ base = $BaseSource; current = $Repository }
    foreach ($Name in $Sources.Keys) {
        foreach ($Project in $Libraries.Values | Select-Object -Unique) {
            $ProjectPath = Join-Path (Join-Path $Sources[$Name] $Project) "$Project.csproj"
            $Output = Join-Path (Join-Path $WorkDirectory $Name) $Project
            Invoke-Native dotnet @('publish', $ProjectPath, '--configuration', 'Release', '--framework', $Framework, '--output', $Output, '-v', 'quiet', '-nologo')
        }
    }

    $ToolPath = Join-Path $WorkDirectory 'tool'
    Invoke-Native dotnet @('tool', 'install', 'Microsoft.DotNet.ApiCompat.Tool', '--version', $ToolVersion, '--tool-path', $ToolPath)
    $Tool = Join-Path $ToolPath 'apicompat'
    $Runtime = Split-Path ([object].Assembly.Location) -Parent
    $Breaking = $false
    foreach ($Library in $Libraries.Keys) {
        $Project = $Libraries[$Library]
        $BaseOutput = Join-Path (Join-Path $WorkDirectory 'base') $Project
        $CurrentOutput = Join-Path (Join-Path $WorkDirectory 'current') $Project
        Write-Host "== $Library"
        $Report = & $Tool --left (Join-Path $BaseOutput "$Library.dll") --right (Join-Path $CurrentOutput "$Library.dll") --left-assembly-references "$BaseOutput,$Runtime" --right-assembly-references "$CurrentOutput,$Runtime" --enable-rule-cannot-change-parameter-name 2>&1 | Out-String
        $ExitCode = $LASTEXITCODE
        Write-Host $Report
        # The tool also ends with 1 when it cannot read a library, so only a listed difference counts as a break.
        if ($Report -match '(?m)\bCP\d{4}\b') {
            $Breaking = $true
        } elseif ($ExitCode -ne 0) {
            throw "The API of $Library could not be compared; apicompat ended with exit code $ExitCode."
        }
    }
} finally {
    if ($BaseSourceAdded) {
        & git -C $Repository worktree remove --force $BaseSource
    }
    if ($RemoveWorkDirectory) {
        Remove-Item -LiteralPath $WorkDirectory -Recurse -Force -ErrorAction SilentlyContinue
    }
}
if ($Breaking) {
    Write-Host 'The public API changed in a way that breaks existing callers.'
    exit 1
}
Write-Host 'The public API is compatible.'
