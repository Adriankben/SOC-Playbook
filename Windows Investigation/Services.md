# Services

**ATT&CK:** T1543.003 Create or Modify System Process: Windows Service, T1574.009 Path Interception by Unquoted Path

## Enumerate

```powershell
# Everything needed to judge a service: binary path, account it runs as, start mode, PID
Get-CimInstance -ClassName Win32_Service |
    Select-Object Name, DisplayName, State, StartMode, StartName, ProcessId, PathName |
    Sort-Object Name

# One service
Get-CimInstance -ClassName Win32_Service -Filter "Name = '<ServiceName>'" | Format-List *
```

`Get-Service` does not show the binary path or the account, so use it only for a quick state check.

## Hunt

```powershell
# Binaries outside the usual locations
Get-CimInstance Win32_Service |
    Where-Object { $_.PathName -and $_.PathName -notmatch '(?i)\\Windows\\|\\Program Files( \(x86\))?\\' } |
    Select-Object Name, StartMode, StartName, PathName

# Services that launch a script host or shell
Get-CimInstance Win32_Service |
    Where-Object { $_.PathName -match '(?i)powershell|cmd(\.exe)? /c|mshta|rundll32|wscript|cscript' } |
    Select-Object Name, PathName

# Unquoted paths containing spaces (privilege escalation vector)
Get-CimInstance Win32_Service |
    Where-Object { $_.PathName -notmatch '^"' -and $_.PathName -match '^[^"]*\s[^"]*\.exe' } |
    Select-Object Name, StartName, PathName
```

Then check the [Logs](Logs.md) for **7045** (System log, service installed) and **4697** (Security log, service installed, needs auditing enabled).

## Contain (after collection)

Hash and copy the service binary first (see [Evidence Collection](Evidence%20Collection.md)).

```powershell
$svc = Get-CimInstance Win32_Service -Filter "Name = '<ServiceName>'"
$svc | Select-Object Name, PathName, StartName, ProcessId   # record before changing anything

# 1. Stop it and stop it from coming back
Stop-Service -Name $svc.Name -Force
Set-Service  -Name $svc.Name -StartupType Disabled

# 2. If the service process survived (or shares a svchost), kill by the service's own PID, not by name
if ($svc.ProcessId -gt 0) { Stop-Process -Id $svc.ProcessId -Force }

# 3. Delete the service once the investigation no longer needs it
sc.exe delete $svc.Name          # Windows PowerShell 5.1 and PowerShell 7
# Remove-Service -Name $svc.Name # PowerShell 6+ only
```

- Write `sc.exe`, not `sc`. In PowerShell `sc` is an alias for `Set-Content`.
- Never pipe a service to `Stop-Process`. It binds by **name**, so it tries to kill a *process* with the service's name, which is usually the wrong one or nothing at all.
- Remove the binary only after it has been hashed and preserved.
