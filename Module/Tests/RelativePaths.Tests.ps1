Describe 'Relative path parameters' {
    BeforeAll {
        Import-Module -Name "$PSScriptRoot/../DomainDetective.psd1" -Force
        $script:folder = (New-Item -ItemType Directory -Path (Join-Path $TestDrive 'location')).FullName

        $inventory = New-Item -ItemType Directory -Path (Join-Path $script:folder 'certificates/inventory')
        Set-Content -LiteralPath (Join-Path $inventory.FullName 'snapshot_443.json') -Encoding Ascii -Value ('{{ "CapturedAtUtc": "{0:yyyy-MM-ddTHH:mm:ssZ}", "Port": 443, "Entries": [ {{ "Host": "www.example.test", "Port": 443 }} ] }}' -f [DateTime]::UtcNow)
        Set-Content -LiteralPath (Join-Path $script:folder 'desired-state.json') -Encoding Ascii -Value '{ "version": 1, "mode": "BaselineOnly", "defaults": { "certificateInventory": { "enabled": true, "baselineProfile": "Strict", "policyOverridesPath": "overrides.json" } } }'
        Set-Content -LiteralPath (Join-Path $script:folder 'overrides.json') -Encoding Ascii -Value '{}'
        Set-Content -LiteralPath (Join-Path $script:folder 'dns.log') -Encoding Ascii -Value ''
        Copy-Item -LiteralPath "$PSScriptRoot/../../DomainDetective.Tests/Reports/rfc9990-example.xml" -Destination (Join-Path $script:folder 'dmarc.xml')
        Push-Location -LiteralPath $script:folder
    }

    AfterAll {
        Pop-Location
    }

    It 'reads the certificate inventory below the current location' {
        [Environment]::CurrentDirectory | Should -Not -Be $script:folder
        (Get-DDCertificateInventoryRisk -CacheDirectory './certificates' -ErrorAction Stop).EndpointCount | Should -Be 1
    }

    It 'loads desired state files from the current location' {
        (New-DDDesiredState -LoadPath './desired-state.json' -ErrorAction Stop).Defaults.CertificateInventory.BaselineProfile | Should -Be 'Strict'
        Test-DDDesiredState -DomainName 'example.test' -DesiredStatePath './desired-state.json' -ErrorAction Stop | Should -Not -BeNullOrEmpty
        Get-DDCertificateInventoryPolicy -CacheDirectory './certificates' -DesiredStatePath './desired-state.json' -DesiredStateDomain 'example.test' -ErrorAction Stop | Should -Not -BeNullOrEmpty
    }

    It 'reads input files from the current location' {
        Test-DDDnsTunneling -DomainName 'example.test' -Path './dns.log' -ErrorAction Stop | Should -Not -BeNullOrEmpty
    }

    It 'imports into a store below the current location' {
        Import-DDDmarcAggregateSnapshot -Path './dmarc.xml' -StorePath './reports' -ErrorAction Stop | Out-Null
        @(Get-ChildItem -LiteralPath (Join-Path $script:folder 'reports') -Recurse -File).Count | Should -BeGreaterThan 0
    }
}
