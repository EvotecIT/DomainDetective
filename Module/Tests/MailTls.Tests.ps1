Describe 'Test-DDEmailProtocolTls cmdlet' {
    BeforeAll {
        . "$PSScriptRoot/LiveDns.ps1"
    }

    It 'returns MailTlsInfo view' {
        Import-Module "$PSScriptRoot/../DomainDetective.psd1" -Force
        $result = Invoke-LiveDnsTest { Test-DDEmailProtocolTls -DomainName 'example.com' -Protocol Smtp }
        $result | Should -BeOfType 'DomainDetective.Views.MailTlsInfo'
    }
}
