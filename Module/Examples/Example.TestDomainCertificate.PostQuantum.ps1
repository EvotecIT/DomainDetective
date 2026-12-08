Import-Module $PSScriptRoot\..\DomainDetective.psd1 -Force

# Which websites negotiate the hybrid post-quantum key exchange (X25519MLKEM768) that current browsers offer?
# This is readiness information: a classical key exchange is not a failure today.
$urls = @('https://www.cloudflare.com', 'https://github.com', 'https://example.com')

$certificates = foreach ($url in $urls) { Test-DDDomainCertificate -Url $url }

# The answer, the group the server chose and the TLS versions it still accepts.
$certificates | Select-Object Url,
    @{ Name = 'PostQuantum'; Expression = { $_.PostQuantumKeyExchange.Status } },
    @{ Name = 'Group'; Expression = { $_.PostQuantumKeyExchange.SelectedGroup } },
    @{ Name = 'Versions'; Expression = { $_.PostQuantumKeyExchange.TlsVersionsOffered -join ', ' } },
    @{ Name = 'CertificateKey'; Expression = { $_.PostQuantumKeyExchange.CertificateKey } } |
    Format-Table -AutoSize

# Sites that fail a ClientHello offering X25519MLKEM768 can break browsers that offer it by default.
$certificates | Where-Object { $_.PostQuantumKeyExchange.HybridHelloRejected } | Select-Object Url, @{ Name = 'Detail'; Expression = { $_.PostQuantumKeyExchange.Detail } }
