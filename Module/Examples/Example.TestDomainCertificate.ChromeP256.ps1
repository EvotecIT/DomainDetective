Import-Module $PSScriptRoot\..\DomainDetective.psd1 -Force

# Which websites in a list are served through a CA certificate with an EC P-256 key?
# Chrome stops trusting those chains from 2027-03-15 when they end in a Chrome Root Store root.
$urls = @('https://evotec.pl', 'https://example.com', 'https://www.microsoft.com')

$certificates = foreach ($url in $urls) { Test-DDDomainCertificate -Url $url }

# Every site with its verdict and, when affected, the CA certificate that causes it.
$certificates | Select-Object Url, ChromeP256Verdict, ChromeP256Ca | Format-Table -AutoSize

# Only the affected sites, grouped by the CA certificate to raise with the CA or hosting provider.
# Grouping on the thumbprint keeps two CA certificates with the same name apart.
$certificates |
    Where-Object ChromeP256Verdict -eq 'Affected' |
    Group-Object { $_.ChromeP256Ca.Thumbprint } |
    Select-Object Count,
        @{ Name = 'CA'; Expression = { $_.Group[0].ChromeP256Ca.Name } },
        @{ Name = 'Expires'; Expression = { $_.Group[0].ChromeP256Ca.NotAfter.ToString('yyyy-MM-dd') } },
        @{ Name = 'Sites'; Expression = { $_.Group.Url -join ', ' } } |
    Format-Table -AutoSize -Wrap
