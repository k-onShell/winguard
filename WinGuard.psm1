Set-StrictMode -Version 2.0

function Get-RegistryValue {
    # Returns $null when the key or value does not exist.
    param([string]$Path, [string]$Name)
    $key = Get-Item -LiteralPath $Path -ErrorAction SilentlyContinue
    if ($key) { $key.GetValue($Name, $null) }
}

function New-Outcome {
    param([ValidateSet('Pass', 'Warn', 'Fail', 'Unknown')][string]$Status, [string]$Detail)
    [pscustomobject]@{ Status = $Status; Detail = $Detail }
}

function Test-RegistryRule {
    # Compares an actual value with the expected ones. A missing value means
    # Windows uses its default, so the rule states whether that default is safe.
    param($Actual, [int[]]$Expected, [string]$WhenMissing = 'Fail')
    if ($null -eq $Actual) { return New-Outcome $WhenMissing 'Not configured (Windows default applies)' }
    if ($Expected -contains $Actual) { return New-Outcome 'Pass' "Value is $Actual" }
    New-Outcome 'Fail' "Value is $Actual, expected $($Expected -join ' or ')"
}

function New-RegistryCheck {
    param([string]$Id, [string]$Title, [string]$Severity, [string]$Path, [string]$Name,
        [int[]]$Expected, [string]$WhenMissing, [string]$Fix)
    [pscustomobject]@{
        Id = $Id; Title = $Title; Severity = $Severity; Fix = $Fix
        Registry = @{ Path = $Path; Name = $Name; Expected = $Expected; WhenMissing = $WhenMissing }
        # Not a closure: GetNewClosure would hide this module's private functions.
        Test = {
            param($Check)
            $rule = $Check.Registry
            Test-RegistryRule (Get-RegistryValue $rule.Path $rule.Name) $rule.Expected $rule.WhenMissing
        }
    }
}

function Get-WinGuardCheck {
    $system = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'
    $lsa = 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa'

    New-RegistryCheck 'WG-01' 'User Account Control is enabled' 'High' $system 'EnableLUA' 1 'Fail' 'Set EnableLUA to 1 and restart'
    New-RegistryCheck 'WG-02' 'Administrators are prompted for elevation' 'Medium' $system 'ConsentPromptBehaviorAdmin' @(1, 2, 3, 4, 5) 'Pass' 'Raise the UAC slider above "Never notify"'
    New-RegistryCheck 'WG-03' 'LSASS runs as a protected process' 'High' $lsa 'RunAsPPL' @(1, 2) 'Warn' 'Set RunAsPPL to 1 and restart'
    New-RegistryCheck 'WG-04' 'WDigest does not cache plaintext passwords' 'High' 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest' 'UseLogonCredential' 0 'Pass' 'Set UseLogonCredential to 0'
    New-RegistryCheck 'WG-05' 'Only NTLMv2 responses are sent' 'Medium' $lsa 'LmCompatibilityLevel' @(3, 4, 5) 'Pass' 'Set LmCompatibilityLevel to 5 after testing legacy devices'
    New-RegistryCheck 'WG-06' 'LLMNR name resolution is disabled' 'Medium' 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient' 'EnableMulticast' 0 'Fail' 'Turn off multicast name resolution in Group Policy'
    New-RegistryCheck 'WG-07' 'PowerShell script block logging is enabled' 'Low' 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging' 'EnableScriptBlockLogging' 1 'Warn' 'Enable script block logging in Group Policy'
    New-RegistryCheck 'WG-08' 'The SMB server requires signing' 'Medium' 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters' 'RequireSecuritySignature' 1 'Warn' 'Set-SmbServerConfiguration -RequireSecuritySignature $true'

    [pscustomobject]@{
        Id = 'WG-09'; Title = 'No automatic logon password is stored'; Severity = 'High'
        Fix = 'Disable automatic logon and delete DefaultPassword'
        Test = {
            # The password itself is never placed in the report.
            $value = Get-RegistryValue 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon' 'DefaultPassword'
            if ([string]::IsNullOrEmpty($value)) { New-Outcome 'Pass' 'No DefaultPassword value' }
            else { New-Outcome 'Fail' 'A plaintext password is stored in the registry' }
        }
    }
    [pscustomobject]@{
        Id = 'WG-10'; Title = 'Remote Desktop is off or requires NLA'; Severity = 'High'
        Fix = 'Require Network Level Authentication, or turn Remote Desktop off'
        Test = {
            $server = 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server'
            $denied = Get-RegistryValue $server 'fDenyTSConnections'
            $nla = Get-RegistryValue "$server\WinStations\RDP-Tcp" 'UserAuthentication'
            if ($null -eq $denied -or $denied -eq 1) { New-Outcome 'Pass' 'Remote Desktop is off' }
            elseif ($nla -eq 1) { New-Outcome 'Pass' 'Remote Desktop is on with NLA' }
            else { New-Outcome 'Fail' 'Remote Desktop is on without NLA' }
        }
    }
    [pscustomobject]@{
        Id = 'WG-11'; Title = 'The firewall is enabled for every profile'; Severity = 'High'
        Fix = 'Set-NetFirewallProfile -All -Enabled True'
        Test = {
            $off = @(Get-NetFirewallProfile -PolicyStore ActiveStore -ErrorAction Stop | Where-Object { "$($_.Enabled)" -ne 'True' })
            if ($off.Count) { New-Outcome 'Fail' "Disabled: $(($off | ForEach-Object { $_.Name }) -join ', ')" }
            else { New-Outcome 'Pass' 'All profiles are enabled' }
        }
    }
    [pscustomobject]@{
        Id = 'WG-12'; Title = 'The SMBv1 server is disabled'; Severity = 'High'
        Fix = 'Set-SmbServerConfiguration -EnableSMB1Protocol $false'
        Test = {
            if ((Get-SmbServerConfiguration -ErrorAction Stop).EnableSMB1Protocol) { New-Outcome 'Fail' 'SMBv1 is enabled' }
            else { New-Outcome 'Pass' 'SMBv1 is disabled' }
        }
    }
    [pscustomobject]@{
        Id = 'WG-13'; Title = 'Defender real-time protection is on'; Severity = 'High'
        Fix = 'Turn on real-time protection, or confirm another antivirus is active'
        Test = {
            $status = Get-MpComputerStatus -ErrorAction Stop
            if (-not $status.RealTimeProtectionEnabled) { New-Outcome 'Warn' 'Off (expected if another antivirus is installed)' }
            elseif ($status.AntivirusSignatureAge -gt 7) { New-Outcome 'Warn' "Signatures are $($status.AntivirusSignatureAge) days old" }
            else { New-Outcome 'Pass' 'On, with recent signatures' }
        }
    }
    [pscustomobject]@{
        Id = 'WG-14'; Title = 'The built-in Guest account is disabled'; Severity = 'Medium'
        Fix = 'Disable the account whose SID ends in -501'
        Test = {
            # Matched by SID because the account name is localized.
            $guest = Get-LocalUser -ErrorAction Stop | Where-Object { $_.SID.Value -like '*-501' }
            if ($guest -and $guest.Enabled) { New-Outcome 'Fail' 'Guest is enabled' }
            else { New-Outcome 'Pass' 'Guest is disabled' }
        }
    }
    [pscustomobject]@{
        Id = 'WG-15'; Title = 'Secure Boot is enabled'; Severity = 'Medium'
        Fix = 'Enable Secure Boot in the UEFI settings'
        Test = {
            if (Confirm-SecureBootUEFI -ErrorAction Stop) { New-Outcome 'Pass' 'Secure Boot is on' }
            else { New-Outcome 'Fail' 'Secure Boot is off' }
        }
    }
}

function Invoke-WinGuard {
    <#
    .SYNOPSIS
        Runs security checks and returns one object per check. Changes nothing.
    #>
    [CmdletBinding()]
    param([object[]]$Check = (Get-WinGuardCheck))
    foreach ($item in $Check) {
        # A check that cannot run is Unknown. It must never look like a pass.
        try { $outcome = & $item.Test $item }
        catch { $outcome = New-Outcome 'Unknown' $_.Exception.Message }
        [pscustomobject]@{
            Id = $item.Id; Status = $outcome.Status; Severity = $item.Severity
            Title = $item.Title; Detail = $outcome.Detail; Fix = $item.Fix
        }
    }
}

Export-ModuleMember -Function Invoke-WinGuard, Get-WinGuardCheck, Test-RegistryRule
