#!/usr/bin/env pwsh
<#
.SYNOPSIS
    Checks that the terminal examples on the website still match the product.

.DESCRIPTION
    Renders the committed recordings again and fails when a picture, replay or data/terminal.json differs from the
    committed one. Then runs the CLI scenes again and fails when the CLI no longer draws what was recorded.
    See Website/captures/README.md.
#>
[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'
$website = Split-Path -Parent $PSScriptRoot
$project = Join-Path $website 'tools/TerminalFrames'
$rendered = @((Join-Path $website 'static/terminal'), (Join-Path $website 'data/terminal.json'))

dotnet build $project --configuration Release --verbosity quiet
if ($LASTEXITCODE -ne 0) { throw 'The TerminalFrames tool did not build.' }
$tool = Join-Path $project 'bin/Release/net10.0/TerminalFrames.dll'

dotnet $tool render $website
if ($LASTEXITCODE -ne 0) { throw 'Rendering the recordings failed.' }
$changes = git -C $website status --porcelain -- @rendered
if ($LASTEXITCODE -ne 0) { throw 'git could not compare the rendered files.' }
if ($changes) {
    git -C $website --no-pager diff --stat -- @rendered
    throw "The rendered files are not the ones made from the recordings. Run render and commit the result:`n$($changes -join "`n")"
}

dotnet $tool verify $website
if ($LASTEXITCODE -ne 0) { throw 'The recordings no longer match the CLI. Run capture and render, look at the pictures, and commit the result.' }
