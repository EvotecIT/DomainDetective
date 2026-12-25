[CmdletBinding()]
param(
    [string] $Path = (Join-Path (Join-Path (Split-Path -Parent $PSScriptRoot) 'Data') 'dnsbl.json'),
    [string[]] $Resolver = @('https://dns.google/resolve', 'https://cloudflare-dns.com/dns-query', 'https://dns.adguard-dns.com/resolve'),
    [switch] $Update
)

function Test-DnsblZones {
    <#
    .SYNOPSIS
    Finds DNS block list zones in Data/dnsbl.json that no longer exist.

    .DESCRIPTION
    Asks several public resolvers about every enabled zone: for the test entry 2.0.0.127.<zone>, which
    a working list publishes, and for the zone itself. Each zone gets one state:

    Active      A resolver returned the test entry.
    Reachable   The zone exists but has no test entry, or the list refuses public resolvers. It stays enabled.
    Unresolved  The resolvers failed or disagreed, for example with SERVFAIL. Check it again another day.
    Dead        Every resolver says that neither the test entry nor the zone exists.

    Some lists answer the test entry while their own name returns NXDOMAIN, so the zone name alone is never
    enough to call a list dead.

    .PARAMETER Path
    The block list file. Defaults to Data/dnsbl.json in this repository.

    .PARAMETER Resolver
    DNS over HTTPS addresses that support the JSON format. At least two are required.

    .PARAMETER Update
    Disables the dead zones in the file and records the reason. Nothing else in the file changes.

    .EXAMPLE
    .\Scripts\Test-DnsblZones.ps1 | Where-Object State -in 'Dead', 'Unresolved'

    .EXAMPLE
    .\Scripts\Test-DnsblZones.ps1 -Update
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string] $Path,
        [Parameter(Mandatory)][ValidateCount(2, 10)][string[]] $Resolver,
        [switch] $Update
    )

    Add-Type -AssemblyName System.Net.Http
    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
    $fullPath = (Resolve-Path -LiteralPath $Path).ProviderPath
    $content = [IO.File]::ReadAllText($fullPath)
    $zones = @(($content | ConvertFrom-Json).providers | Where-Object { $_.Enabled })
    $questions = @(foreach ($zone in $zones) {
        foreach ($server in $Resolver) {
            [pscustomobject] @{ Zone = $zone.Domain; IsTest = $true; Uri = "${server}?name=2.0.0.127.$($zone.Domain)&type=A"; Status = -1; Addresses = @() }
            [pscustomobject] @{ Zone = $zone.Domain; IsTest = $false; Uri = "${server}?name=$($zone.Domain)&type=NS"; Status = -1; Addresses = @() }
        }
    })

    $client = New-Object Net.Http.HttpClient
    try {
        $client.Timeout = [TimeSpan]::FromSeconds(10)
        $client.DefaultRequestHeaders.Add('Accept', 'application/dns-json')
        $batchSize = 30
        # The second pass asks again only where no reply arrived.
        foreach ($attempt in 1, 2) {
            $open = @($questions | Where-Object { $_.Status -lt 0 })
            for ($start = 0; $start -lt $open.Count; $start += $batchSize) {
                Write-Progress -Activity 'Checking DNS block lists' -Status "Pass $attempt" -PercentComplete (100 * $start / $open.Count)
                $batch = @($open | Select-Object -Skip $start -First $batchSize)
                $tasks = @($batch | ForEach-Object { $client.GetStringAsync($_.Uri) })
                for ($i = 0; $i -lt $batch.Count; $i++) {
                    try {
                        $reply = $tasks[$i].GetAwaiter().GetResult() | ConvertFrom-Json
                        if ($null -eq $reply.Status) { throw 'The reply has no status.' }
                        $batch[$i].Addresses = @($reply.Answer | Where-Object { $_ -and $_.type -eq 1 } | ForEach-Object { $_.data })
                        $batch[$i].Status = [int] $reply.Status
                    } catch {
                        Write-Verbose "No reply from $($batch[$i].Uri): $($_.Exception.Message)"
                    }
                }
            }
        }
    } finally {
        $client.Dispose()
    }
    Write-Progress -Activity 'Checking DNS block lists' -Completed

    $results = foreach ($group in $questions | Group-Object -Property Zone) {
        $test = @($group.Group | Where-Object { $_.IsTest })
        $apex = @($group.Group | Where-Object { -not $_.IsTest })
        # 127.255.255.x is how lists tell a public resolver that it may not ask.
        if (@($test.Addresses | Where-Object { $_ -like '127.*' -and $_ -notlike '127.255.255.*' }).Count -gt 0) {
            $state = 'Active'
        } elseif (@($group.Group | Where-Object { $_.Status -ne 3 }).Count -eq 0) {
            $state = 'Dead'
        } elseif (@($group.Group | Where-Object { $_.Status -eq 0 }).Count -gt 0) {
            $state = 'Reachable'
        } else {
            $state = 'Unresolved'
        }
        [pscustomobject] @{
            Domain     = $group.Name
            State      = $state
            TestStatus = @($test | ForEach-Object { $_.Status }) -join ','
            ZoneStatus = @($apex | ForEach-Object { $_.Status }) -join ','
        }
    }

    if ($Update) {
        $reason = 'Zone no longer exists (NXDOMAIN), checked {0}' -f (Get-Date).ToString('yyyy-MM-dd', [Globalization.CultureInfo]::InvariantCulture)
        foreach ($dead in @($results | Where-Object { $_.State -eq 'Dead' })) {
            $pattern = '("Domain":\s*"' + [regex]::Escape($dead.Domain) + '",\s*"Enabled":\s*)true(,\s*"Comment":\s*)(?:null|"(?:[^"\\]|\\.)*")'
            if (-not [regex]::IsMatch($content, $pattern)) {
                throw "Could not find the entry for $($dead.Domain) in $fullPath. The file was not changed."
            }
            $content = [regex]::Replace($content, $pattern, ('${1}false${2}"' + $reason + '"'))
        }
        [IO.File]::WriteAllText($fullPath, $content, (New-Object Text.UTF8Encoding $false))
    }

    $results
}

Test-DnsblZones -Path $Path -Resolver $Resolver -Update:$Update
