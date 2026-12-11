# Dependency-free tests, so they run on a stock Windows installation.
$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot
Import-Module (Join-Path $root 'WinGuard.psm1') -Force
$script:failed = 0

function Assert-Equal($Name, $Actual, $Expected) {
    if ($Actual -eq $Expected) { "ok    $Name" }
    else { $script:failed++; "FAIL  $Name (got '$Actual', expected '$Expected')" }
}

Assert-Equal 'expected value passes' (Test-RegistryRule 1 1).Status 'Pass'
Assert-Equal 'any listed value passes' (Test-RegistryRule 5 @(3, 4, 5)).Status 'Pass'
Assert-Equal 'other value fails' (Test-RegistryRule 0 1).Status 'Fail'
Assert-Equal 'zero is not treated as missing' (Test-RegistryRule 0 0 'Fail').Status 'Pass'
Assert-Equal 'missing value uses the safe default' (Test-RegistryRule $null 0 'Pass').Status 'Pass'
Assert-Equal 'missing value fails by default' (Test-RegistryRule $null 1).Status 'Fail'

$broken = [pscustomobject]@{ Id = 'X'; Title = 't'; Severity = 'High'; Fix = 'f'; Test = { throw 'denied' } }
$result = Invoke-WinGuard -Check $broken
Assert-Equal 'a check that throws is Unknown' $result.Status 'Unknown'
Assert-Equal 'the error is kept as detail' $result.Detail 'denied'

$checks = @(Get-WinGuardCheck)
Assert-Equal 'check IDs are unique' @($checks | Select-Object -ExpandProperty Id -Unique).Count $checks.Count

$json = & powershell.exe -NoProfile -ExecutionPolicy Bypass -File (Join-Path $root 'WinGuard.ps1') -Format Json | Out-String
$report = ConvertFrom-Json $json
Assert-Equal 'a real run reports every check' @($report).Count $checks.Count
Assert-Equal 'a real run only uses known statuses' @($report | Where-Object { 'Pass', 'Warn', 'Fail', 'Unknown' -notcontains $_.Status }).Count 0
$registryIds = 1..8 | ForEach-Object { 'WG-{0:d2}' -f $_ }
Assert-Equal 'registry checks always reach a result' @($report | Where-Object { $registryIds -contains $_.Id -and $_.Status -eq 'Unknown' }).Count 0

"$script:failed failed"
exit [int]($script:failed -gt 0)
