# WinGuard

A read-only security audit for Windows, written in PowerShell. It checks 15
settings, explains each result and suggests a fix. It never changes anything.

## Checks

User Account Control, LSASS protection, WDigest, NTLM level, LLMNR, script block
logging, SMB signing, SMBv1, stored logon passwords, Remote Desktop, firewall,
Microsoft Defender, the Guest account and Secure Boot.

## Usage

Requires Windows 10 or later with Windows PowerShell 5.1.

```powershell
powershell -ExecutionPolicy Bypass -File WinGuard.ps1
powershell -ExecutionPolicy Bypass -File WinGuard.ps1 -Format Json -FailOn High
```

| Status | Meaning |
| --- | --- |
| `PASS` | The setting is secure |
| `WARN` | It could be better, or depends on your environment |
| `FAIL` | The setting is insecure |
| `UNKNOWN` | The check could not run, often because it needs administrator rights |

A check that cannot run is never counted as a pass. With `-FailOn`, the exit
code is `1` when a check of at least that severity fails.

## Adding a check

Most checks are one line in `WinGuard.psm1`:

```powershell
New-RegistryCheck 'WG-16' 'Title' 'Medium' 'HKLM:\Path' 'ValueName' 1 'Fail' 'How to fix it'
```

The seventh argument is the status to report when the value does not exist,
because a missing value means that Windows uses its default.

## Limitations

- Covers a small set of important settings, not a full benchmark such as CIS
- Reports can describe weaknesses of your computer, so do not publish them

## Tests

```powershell
powershell -ExecutionPolicy Bypass -File tests\Run-Tests.ps1
```

## License

MIT
