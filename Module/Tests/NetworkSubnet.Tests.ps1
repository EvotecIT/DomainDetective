Describe 'Network subnet cmdlets' {
    BeforeAll {
        Import-Module "$PSScriptRoot/../DomainDetective.psd1" -Force
    }
    It 'reports an invalid subnet and continues with the next one' {
        $result = 'nonsense', '10.0.0.5/24' | Get-DDNetworkSubnet -ErrorAction SilentlyContinue -ErrorVariable problems
        $result.Subnet | Should -Be '10.0.0.0/24'
        $problems[0].FullyQualifiedErrorId | Should -BeLike 'InvalidSubnet*'
    }
    It 'splits by prefix length or count and stops when the caller has enough' {
        (Split-DDNetworkSubnet -Subnet '10.0.0.0/16' -Count 5 | Measure-Object).Count | Should -Be 8
        (Split-DDNetworkSubnet -Subnet '2001:db8::/32' -PrefixLength 64 | Select-Object -First 2).Subnet | Should -Be @('2001:db8::/64', '2001:db8:0:1::/64')
    }
    It 'merges everything sent through the pipeline' {
        ('10.0.0.0/25', '10.0.0.128/25' | Merge-DDNetworkSubnet).Subnet | Should -Be '10.0.0.0/24'
    }
    It 'returns true or false with Quiet' {
        '10.1.2.3', '11.1.2.3' | Test-DDNetworkSubnet -Subnet '10.0.0.0/8' -Quiet | Should -Be @($true, $false)
    }
}
