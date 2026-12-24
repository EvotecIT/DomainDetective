function Invoke-LiveDnsTest {
    <#
    .SYNOPSIS
    Runs a command that queries live DNS, and skips the current test when DNS is not available.

    .DESCRIPTION
    A failed DNS query is tried again twice. When it keeps failing, the test is skipped with the reason, because that says
    nothing about the command. Any other error is thrown, also when the command returned data, so the test fails on it.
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
        $DnsProblems = @($Problems | Where-Object { "$($_.Exception)" -match 'DnsQueryFailureException' })
        $OtherProblems = @($Problems | Where-Object { "$($_.Exception)" -notmatch 'DnsQueryFailureException' })
        if ($OtherProblems.Count -gt 0) {
            throw $OtherProblems[0]
        }
        if ($Results.Count -gt 0 -or $DnsProblems.Count -eq 0) {
            break
        }
        if ($Attempt -lt 3) {
            Start-Sleep -Seconds 2
        }
    }
    if ($Results.Count -eq 0 -and $DnsProblems.Count -gt 0) {
        Set-ItResult -Skipped -Because "DNS is not available: $($DnsProblems[0].Exception.Message)"
    }
    foreach ($Problem in $DnsProblems) {
        Write-Warning "$Problem"
    }
    $Results
}
