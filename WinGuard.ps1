<#
.SYNOPSIS
    Read-only security audit of a Windows computer.
.PARAMETER Format
    Text (default), Json or Csv.
.PARAMETER FailOn
    Exit with code 1 when a check of at least this severity fails.
.EXAMPLE
    .\WinGuard.ps1
.EXAMPLE
    .\WinGuard.ps1 -Format Json -FailOn High > report.json
#>
[CmdletBinding()]
param(
    [ValidateSet('Text', 'Json', 'Csv')][string]$Format = 'Text',
    [ValidateSet('Low', 'Medium', 'High')][string]$FailOn
)
Import-Module (Join-Path $PSScriptRoot 'WinGuard.psm1') -Force
$results = @(Invoke-WinGuard)

switch ($Format) {
    'Json' { ConvertTo-Json -InputObject $results }
    'Csv' { $results | ConvertTo-Csv -NoTypeInformation }
    'Text' {
        foreach ($result in $results) {
            '[{0,-7}] {1}  {2}' -f $result.Status.ToUpper(), $result.Id, $result.Title
            if ($result.Status -ne 'Pass') {
                "            $($result.Detail)"
                if ($result.Status -ne 'Unknown') { "            Fix: $($result.Fix)" }
            }
        }
        ''
        ($results | Group-Object Status | Sort-Object Name | ForEach-Object { "$($_.Name): $($_.Count)" }) -join '  '
        if ($results | Where-Object { $_.Status -eq 'Unknown' }) { 'Some checks could not run. Try again as administrator.' }
    }
}

if ($FailOn) {
    $rank = @{ Low = 1; Medium = 2; High = 3 }
    if ($results | Where-Object { $_.Status -eq 'Fail' -and $rank[$_.Severity] -ge $rank[$FailOn] }) { exit 1 }
}
exit 0
