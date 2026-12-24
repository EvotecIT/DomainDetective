Describe 'Test-DDEmailMtaSts cmdlet' {
    BeforeAll {
        . "$PSScriptRoot/LiveDns.ps1"
    }

    It 'returns MtastsInfo view' {
        Import-Module "$PSScriptRoot/../DomainDetective.psd1" -Force
        $result = Invoke-LiveDnsTest { Test-DDEmailMtaSts -DomainName 'example.com' }
        $result | Should -BeOfType 'DomainDetective.Views.MtastsInfo'
    }
}
