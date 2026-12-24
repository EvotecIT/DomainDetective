Describe 'Test-DDDnsForwardReverse cmdlet' {
    BeforeAll {
        . "$PSScriptRoot/LiveDns.ps1"
    }

    It 'executes and returns data' {
        Import-Module "$PSScriptRoot/../DomainDetective.psd1" -Force
        $result = Invoke-LiveDnsTest { Test-DDDnsForwardReverse -DomainName 'example.com' -DnsEndpoint System }
        $result | Should -Not -BeNullOrEmpty
    }
    It 'throws if DomainName is empty' {
        Import-Module "$PSScriptRoot/../DomainDetective.psd1" -Force
        { Test-DDDnsForwardReverse -DomainName '' } | Should -Throw
    }
}
