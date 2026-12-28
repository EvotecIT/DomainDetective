[CmdletBinding()]
param(
    [string] $RepositoryRoot = (Split-Path -Parent $PSScriptRoot),
    [string] $AzureServiceTagsUrl
)

function Update-HostingRanges {
    <#
    .SYNOPSIS
    Refreshes the published cloud, CDN and hosting address ranges bundled with DomainDetective.

    .DESCRIPTION
    Builds DomainDetective and runs HostingRangeUpdater, which downloads the ranges AWS, Google Cloud,
    Microsoft Azure, Oracle Cloud, Cloudflare, Fastly, Akamai, DigitalOcean and Linode publish and writes
    Data/hosting_ranges.tsv.gz, the compact format read by HostingRangeCatalog. Each line is: CIDR, provider,
    kind (Cloud, Cdn or Hosting), service and region, separated by tabs. Lines starting with "as" map an
    autonomous system number to a provider; they are used only when no published range matches. The existing
    file is replaced only after every source downloaded and parsed.

    Applications can run the same update at run time with HostingRangeUpdater.UpdateAsync and load the result
    with HostingRangeCatalog.LoadFile.

    Microsoft publishes the Azure service-tag file under a new name every week. The updater reads the current
    link from the download details page; pass -AzureServiceTagsUrl when that page changes.

    .PARAMETER RepositoryRoot
    Root directory of the DomainDetective repository.

    .PARAMETER AzureServiceTagsUrl
    Direct URL of a ServiceTags_Public_*.json file, used instead of the details page.

    .EXAMPLE
    .\Scripts\Update-HostingRanges.ps1
    #>
    [CmdletBinding()]
    param(
        [string] $RepositoryRoot = (Split-Path -Parent $PSScriptRoot),
        [string] $AzureServiceTagsUrl
    )

    $framework = if ($PSVersionTable.PSEdition -eq 'Desktop') { 'net472' } else { 'net10.0' }
    $project = Join-Path (Join-Path $RepositoryRoot 'DomainDetective') 'DomainDetective.csproj'
    dotnet build $project -c Release -f $framework -nologo -v quiet | Out-Host
    if ($LASTEXITCODE -ne 0) {
        throw 'Building DomainDetective failed.'
    }
    $assembly = Join-Path (Join-Path (Join-Path (Join-Path (Join-Path $RepositoryRoot 'DomainDetective') 'bin') 'Release') $framework) 'DomainDetective.dll'
    Add-Type -Path $assembly

    $options = New-Object DomainDetective.Providers.Hosting.HostingRangeUpdateOptions
    if ($AzureServiceTagsUrl) {
        $options.AzureServiceTagsUrl = $AzureServiceTagsUrl
    }
    $outputPath = Join-Path (Join-Path $RepositoryRoot 'Data') 'hosting_ranges.tsv.gz'
    $result = [DomainDetective.Providers.Hosting.HostingRangeUpdater]::UpdateAsync($outputPath, $options, [Threading.CancellationToken]::None).GetAwaiter().GetResult()

    [pscustomobject] @{
        Ranges          = $result.Catalog.RangeCount
        Providers       = ($result.RangesByProvider.GetEnumerator() | ForEach-Object { "$($_.Key) $($_.Value)" }) -join ', '
        CompressedBytes = (Get-Item -LiteralPath $outputPath).Length
    }
}

Update-HostingRanges @PSBoundParameters
