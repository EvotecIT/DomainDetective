Import-Module $PSScriptRoot\..\DomainDetective.psd1 -Force

# Which public certificates are still renewed by hand, and how often will they need renewing as lifetimes shrink?
# The verdict comes from each name's certificate history in certificate transparency, never from the issuer.
$domains = @('evotec.pl', 'evotec.xyz', 'example.com')

$series = $domains | Test-DDCertificateRenewal

# Every series with its verdict.
$series | Format-Table -AutoSize

# Only the series renewed by hand, soonest expiry first, with the renewals a year they need at the next lifetime step.
$series |
    Where-Object Verdict -eq 'Manual' |
    Sort-Object NextExpiry |
    Select-Object Domain, Name, Issuer, Cadence,
        @{ Name = 'NextExpiry'; Expression = { $_.NextExpiry.ToString('yyyy-MM-dd') } },
        @{ Name = 'From'; Expression = { $_.NextStep.EffectiveText } },
        @{ Name = 'RenewalsPerYear'; Expression = { $_.RenewalsPerYearAtNextStep } } |
    Format-Table -AutoSize

# The same series grouped by issuer, to raise automation with each CA or hosting provider.
$series |
    Where-Object Verdict -eq 'Manual' |
    Group-Object Issuer |
    Sort-Object Count -Descending |
    Select-Object Count, Name, @{ Name = 'Names'; Expression = { $_.Group.Name -join ', ' } } |
    Format-Table -AutoSize -Wrap
