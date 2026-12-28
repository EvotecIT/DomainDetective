param(
    [Alias('ConfigurationGateMode')]
    [ValidateSet('Manifest', 'Documentation', 'Build', 'Publish')]
    [string] $RunMode = 'Build',

    [bool] $SignModule = $true,

    [bool] $UpdateVersions = $true,

    [string] $ModuleVersion = '1.0.X',

    [switch] $SkipInstall,

    [string] $ProjectBuildConfigPath = '..\Build\project.build.json',

    [string] $NuGetApiKeyPath = 'C:\Support\Important\NugetOrgEvotec.txt',

    [string] $PowerShellGalleryApiKeyPath = 'C:\Support\Important\PowerShellGalleryAPI.txt',

    [string] $GitHubApiKeyPath = 'C:\Support\Important\GitHubAPI.txt'
)

# 3.0.211 makes the packaged module tell PowerShell 7 releases older than 7.6 which version it needs.
Import-Module PSPublishModule -MinimumVersion '3.0.211' -Force -ErrorAction Stop

if (-not $UpdateVersions -and -not $PSBoundParameters.ContainsKey('ModuleVersion')) {
    # Keep the version that is already in the manifest
    $ModuleVersion = (Import-PowerShellDataFile -Path (Join-Path $PSScriptRoot '..\DomainDetective.psd1')).ModuleVersion
}

Build-Module -ModuleName 'DomainDetective' -RunMode $RunMode -SkipInstall:$SkipInstall {
    # Usual defaults as per standard module
    $Manifest = [ordered] @{
        ModuleVersion        = $ModuleVersion
        CompatiblePSEditions = @('Desktop', 'Core')
        GUID                 = 'a2986f0d-da11-43f5-a252-f9e1d1699776'
        Author               = 'Przemyslaw Klys'
        CompanyName          = 'Evotec'
        Copyright            = "(c) 2011 - $((Get-Date).Year) Przemyslaw Klys @ Evotec. All rights reserved."
        Description          = 'DomainDetective is a PowerShell module that provides features to work with domains, DNS, and other related information.'
        Tags                 = @('Windows', 'MacOS', 'Linux')
        IconUri              = 'https://raw.githubusercontent.com/EvotecIT/DomainDetective/master/Assets/Icons/DomainDetective.png'
        LicenseUri           = 'https://github.com/EvotecIT/DomainDetective/blob/master/LICENSE'
        ProjectUri           = 'https://github.com/EvotecIT/DomainDetective'
        PowerShellVersion    = '5.1'
    }
    New-ConfigurationManifest @Manifest
    New-ConfigurationInformation -IncludeRoot '*.psm1', '*.psd1', '*.Libraries.ps1', 'License*'


    $ConfigurationFormat = [ordered] @{
        RemoveComments                              = $false

        PlaceOpenBraceEnable                        = $true
        PlaceOpenBraceOnSameLine                    = $true
        PlaceOpenBraceNewLineAfter                  = $true
        PlaceOpenBraceIgnoreOneLineBlock            = $false

        PlaceCloseBraceEnable                       = $true
        PlaceCloseBraceNewLineAfter                 = $false
        PlaceCloseBraceIgnoreOneLineBlock           = $false
        PlaceCloseBraceNoEmptyLineBefore            = $true

        UseConsistentIndentationEnable              = $true
        UseConsistentIndentationKind                = 'space'
        UseConsistentIndentationPipelineIndentation = 'IncreaseIndentationAfterEveryPipeline'
        UseConsistentIndentationIndentationSize     = 4

        UseConsistentWhitespaceEnable               = $true
        UseConsistentWhitespaceCheckInnerBrace      = $true
        UseConsistentWhitespaceCheckOpenBrace       = $true
        UseConsistentWhitespaceCheckOpenParen       = $true
        UseConsistentWhitespaceCheckOperator        = $true
        UseConsistentWhitespaceCheckPipe            = $true
        UseConsistentWhitespaceCheckSeparator       = $true

        AlignAssignmentStatementEnable              = $true
        AlignAssignmentStatementCheckHashtable      = $true

        UseCorrectCasingEnable                      = $true
    }
    # format PSD1 and PSM1 files when merging into a single file
    # enable formatting is not required as Configuration is provided
    New-ConfigurationFormat -ApplyTo 'OnMergePSM1', 'OnMergePSD1' -Sort None @ConfigurationFormat
    # format PSD1 and PSM1 files within the module
    # enable formatting is required to make sure that formatting is applied (with default settings)
    New-ConfigurationFormat -ApplyTo 'DefaultPSD1', 'DefaultPSM1' -EnableFormatting -Sort None
    # when creating PSD1 use special style without comments and with only required parameters
    New-ConfigurationFormat -ApplyTo 'DefaultPSD1', 'OnMergePSD1' -PSD1Style 'Minimal'

    # configuration for documentation, at the same time it enables documentation processing
    New-ConfigurationDocumentation -Enable -PathReadme 'Docs\Readme.md' -Path 'Docs' -SyncExternalHelpToProjectRoot

    New-ConfigurationImportModule -ImportSelf -ImportRequiredModules

    $newConfigurationBuildSplat = @{
        Enable                               = $true
        SignModule                           = $SignModule
        MergeModuleOnBuild                   = $true
        MergeFunctionsFromApprovedModules    = $true
        CertificateThumbprint                = '92e95fb58effa6a4a75e77a33cdd6bfe6dd30f1a'
        NETProjectPath                       = '..\DomainDetective.PowerShell\DomainDetective.PowerShell.csproj'
        ResolveBinaryConflicts               = $true
        ResolveBinaryConflictsName           = 'DomainDetective.PowerShell'
        NETProjectName                       = 'DomainDetective.PowerShell'
        NETBinaryModule                      = 'DomainDetective.PowerShell.dll'
        NETConfiguration                     = 'Release'
        NETFramework                         = 'net10.0', 'net472'
        NETHandleAssemblyWithSameName        = $true
        NETAssemblyLoadContext               = $true
        DotSourceLibraries                   = $true
        DotSourceClasses                     = $true
        DeleteTargetModuleBeforeBuild        = $true
        NETBinaryModuleDocumentation         = $true
        SyncNETProjectVersion                = $UpdateVersions
    }

    New-ConfigurationBuild @newConfigurationBuildSplat

    $GitHubTokenPath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($GitHubApiKeyPath)
    $projectBuildOptions = @{
        PublishApiKeyFilePath = $NuGetApiKeyPath
        GitHubAccessTokenFilePath = $GitHubTokenPath
    }
    New-ConfigurationProjectBuild -Name 'DomainDetective' -ConfigPath $ProjectBuildConfigPath -Enabled -BuildBeforeModule -UseAsReleaseVersionSource:$UpdateVersions -ProvideLocalNuGetFeed -UpdateVersions:$UpdateVersions -SignAssemblies:$SignModule -SignPackages:$SignModule -PublishNuget:($RunMode -eq 'Publish') -PublishGitHub:($RunMode -eq 'Publish') -Options $projectBuildOptions
    $ReleaseVersionSource = if ($UpdateVersions) { 'ProjectBuild' } else { 'Module' }
    New-ConfigurationRelease -StageRoot '..\Artifacts\UploadReady' -VersionSource $ReleaseVersionSource -PrimaryProject 'DomainDetective' -SynchronizeModuleVersion:$UpdateVersions -BuildOrder 'Packages', 'Module' -PublishOrder 'NuGet', 'PowerShellGallery', 'GitHub'

    New-ConfigurationArtefact -Type Unpacked -Enable -Path '..\Artifacts\Unpacked' -ModulesPath 'Modules'
    New-ConfigurationArtefact -Type Packed -Enable -Path '..\Artifacts\Packed' -IncludeTagName -ArtefactName 'DomainDetective-PowerShellModule.<TagModuleVersionWithPreRelease>.zip' -ID 'ToGitHub'

    # global options for publishing to github/psgallery
    New-ConfigurationPublish -Type PowerShellGallery -FilePath $PowerShellGalleryApiKeyPath -Enabled:$false
    New-ConfigurationPublish -Type GitHub -FilePath $GitHubTokenPath -UserName 'EvotecIT' -RepositoryName 'DomainDetective' -Enabled:$false -ID 'ToGitHub' -GenerateReleaseNotes -OverwriteTagName 'DomainDetective-v{ModuleVersionWithPreRelease}'
} -ExitCode -ErrorAction Stop
