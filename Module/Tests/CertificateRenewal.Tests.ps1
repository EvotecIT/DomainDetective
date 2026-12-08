Describe 'Test-DDCertificateRenewal cmdlet' {
    BeforeAll {
        Import-Module "$PSScriptRoot/../DomainDetective.psd1" -Force
        $now = [DateTimeOffset]::UtcNow
        function New-TestSeries([string] $Name, [string] $Issuer, [int] $Interval, [int] $Validity, [int] $Count) {
            foreach ($Index in 0..($Count - 1)) {
                [DomainDetective.CertificateIssuance] @{
                    Name         = $Name
                    Domain       = 'example.com'
                    Issuer       = $Issuer
                    NotBeforeUtc = $now.AddDays(-10 - $Index * $Interval)
                    NotAfterUtc  = $now.AddDays(-10 - $Index * $Interval + $Validity)
                }
            }
        }
        $History = @(
            New-TestSeries -Name 'www.example.com' -Issuer 'O=Example CA' -Interval 365 -Validity 397 -Count 4
            New-TestSeries -Name 'api.example.com' -Issuer 'O=Example CA' -Interval 60 -Validity 90 -Count 6
        )
    }
    It 'classifies a supplied history and shows the verdict by default' {
        $Series = Test-DDCertificateRenewal -Issuance $History
        ($Series | Where-Object Name -eq 'www.example.com').Verdict | Should -Be 'Manual'
        ($Series | Where-Object Name -eq 'api.example.com').Verdict | Should -Be 'Automated'
        $Series[0].PSStandardMembers.DefaultDisplayPropertySet.ReferencedPropertyNames | Should -Contain 'Verdict'
    }
    It 'applies stricter thresholds when given options' {
        $Options = [DomainDetective.CertificateRenewalCadenceOptions] @{ MinimumRenewals = 10 }
        (Test-DDCertificateRenewal -Issuance $History -Options $Options).Verdict | Should -Be @('InsufficientHistory', 'InsufficientHistory')
    }
}
