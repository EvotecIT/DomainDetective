Import-Module $PSScriptRoot\..\DomainDetective.psd1 -Force

$domains = @('evotec.pl', 'evotec.xyz')

$spf = Test-DDEmailSpfRecord -DomainName $domains
$dmarc = Test-DDEmailDmarcRecord -DomainName $domains
$dkim = Test-DDEmailDkimRecord -DomainName $domains -Selectors @('s1', 's2')

($spf + $dmarc + $dkim) | Export-DDSecurityReport -ExportFormat Word -ExportPath "$PSScriptRoot\Reports" -OpenReport

#($spf) | Export-DDSecurityReport -ExportFormat Word, Excel, Html -ExportPath "$PSScriptRoot\Reports" -OpenReport
#($spf) | Export-DDSecurityReport -ExportFormat Html -ExportPath "$PSScriptRoot\Reports" -OpenReport
#($spf) | Export-DDSecurityReport -ExportFormat Excel -ExportPath "$PSScriptRoot\Reports" -OpenReport
