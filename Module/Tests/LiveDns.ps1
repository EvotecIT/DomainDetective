function Invoke-LiveDnsTest {
    <#
    .SYNOPSIS
    Runs a command that queries live DNS, and skips the current test when DNS is not available.

    .DESCRIPTION
    A failed DNS query is tried again twice. When it keeps failing, the test is skipped with the reason, because that says
    nothing about the command. Any other error is written, so the test fails on it.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [scriptblock] $ScriptBlock
    )
    # Failed queries have to arrive here instead of ending the test.
    $ErrorActionPreference = 'Continue'
    foreach ($Attempt in 1..3) {
        $Problems = @()
        $Results = @()
        try {
            foreach ($Item in @(& $ScriptBlock 2>&1)) {
                if ($Item -is [System.Management.Automation.ErrorRecord]) {
                    $Problems += $Item
                } else {
                    $Results += $Item
                }
            }
        } catch {
            $Problems += $_
        }
        $DnsProblem = $Problems | Where-Object { "$($_.Exception)" -match 'DnsQueryFailureException' } | Select-Object -First 1
        if ($Results.Count -gt 0 -or -not $DnsProblem) {
            break
        }
        if ($Attempt -lt 3) {
            Start-Sleep -Seconds 2
        }
    }
    if ($Results.Count -eq 0 -and $DnsProblem) {
        Set-ItResult -Skipped -Because "DNS is not available: $($DnsProblem.Exception.Message)"
    }
    foreach ($Problem in $Problems) {
        Write-Warning "$Problem"
    }
    $Results
}
