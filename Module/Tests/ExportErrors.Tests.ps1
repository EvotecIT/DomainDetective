Describe 'Export paths and errors' {
    BeforeAll {
        Import-Module -Name "$PSScriptRoot/../DomainDetective.psd1" -Force
        Set-DDExportOptions -Reset
        [DomainDetective.PowerShell.ExportDefaults]::OpenInBrowser = $false
        $script:headers = "From: sender@example.test`r`nTo: recipient@example.test`r`nSubject: Offline message fixture`r`n"
    }

    AfterAll {
        Set-DDExportOptions -Reset
    }

    It 'resolves relative paths against the current location' {
        $folder = (New-Item -ItemType Directory -Path (Join-Path $TestDrive 'location')).FullName
        Push-Location -LiteralPath $folder
        try {
            Get-DDEmailMessageHeaderInfo -HeaderText $script:headers -ExportFormat Html, Json -ExportPath './reports/message.html' -ErrorAction Stop | Out-Null
            Get-DDEmailMessageHeaderInfo -HeaderText $script:headers -ExportFormat Json -ErrorAction Stop | Out-Null
        } finally {
            Pop-Location
        }
        (Get-ChildItem -LiteralPath (Join-Path $folder 'reports') -File).Name | Sort-Object | Should -Be @('message.html', 'message.json')
        @(Get-ChildItem -LiteralPath $folder -File -Filter 'message-header_*.json').Count | Should -Be 1
    }

    It 'reports a failed export as an error' {
        $blocked = Join-Path $TestDrive 'blocked'
        Set-Content -LiteralPath $blocked -Value 'a file where a folder is expected'
        $path = Join-Path $blocked 'message.html'
        Get-DDEmailMessageHeaderInfo -HeaderText $script:headers -ExportFormat Html -ExportPath $path -ErrorAction SilentlyContinue -ErrorVariable failure | Out-Null
        @($failure | Where-Object { $_.FullyQualifiedErrorId -like 'ExportFailed*' }).Count | Should -Be 1
        { Get-DDEmailMessageHeaderInfo -HeaderText $script:headers -ExportFormat Html -ExportPath $path -ErrorAction Stop } | Should -Throw
    }
}
