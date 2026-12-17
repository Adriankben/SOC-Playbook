# Registry and Autostart Persistence

**ATT&CK:** T1547.001 Registry Run Keys / Startup Folder, T1547.004 Winlogon Helper DLL, T1546.012 Image File Execution Options Injection, T1546.003 WMI Event Subscription

## Fastest full sweep: Autoruns

Sysinternals Autoruns checks every autostart location, including the ones below:

```powershell
# All locations, hashes, signature check, hide Microsoft-signed entries, CSV output
.\autorunsc64.exe -accepteula -nobanner -a * -c -h -s -m > "E:\IR\$env:COMPUTERNAME`_autoruns.csv"
```

The rest of this page covers checking by hand when you can't run Autoruns.

## HKCU is the account you're running as

In an elevated or remote session, `HKCU:` is **your** hive, not the user's. To check the affected user, go through `HKEY_USERS` with their SID:

```powershell
Get-ChildItem Registry::HKEY_USERS | Select-Object PSChildName      # loaded user hives (SIDs)
Get-ItemProperty 'Registry::HKEY_USERS\<SID>\Software\Microsoft\Windows\CurrentVersion\Run'
```

The user must be logged on for the hive to be loaded. Otherwise load `C:\Users\<user>\NTUSER.DAT` with `reg load` (read-only analysis: work on a copy).

## Run keys

```powershell
$runKeys = @(
    'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run'
    'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce'
    'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run'
    'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce'
    'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run'
    'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce'
)
foreach ($key in $runKeys) {
    $item = Get-ItemProperty -Path $key -ErrorAction SilentlyContinue
    if ($item) {
        $item.PSObject.Properties |
            Where-Object Name -notlike 'PS*' |
            Select-Object @{n='Key'; e={ $key }}, Name, Value
    }
}
```

## Other autostart locations

```powershell
# Winlogon: Userinit should be "C:\Windows\system32\userinit.exe," and Shell should be "explorer.exe"
Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon' | Select-Object Userinit, Shell

# Image File Execution Options: a "Debugger" value hijacks the target executable
Get-ChildItem 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options' |
    Get-ItemProperty | Where-Object Debugger | Select-Object PSChildName, Debugger

# AppInit_DLLs: should normally be empty
Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows' | Select-Object AppInit_DLLs, LoadAppInit_DLLs

# Startup folders
Get-ChildItem "$env:APPDATA\Microsoft\Windows\Start Menu\Programs\Startup"
Get-ChildItem "$env:ProgramData\Microsoft\Windows\Start Menu\Programs\StartUp"

# WMI event subscriptions (fileless persistence). A filter + consumer + binding together = persistence.
Get-CimInstance -Namespace root\subscription -ClassName __EventFilter
Get-CimInstance -Namespace root\subscription -ClassName CommandLineEventConsumer
Get-CimInstance -Namespace root\subscription -ClassName ActiveScriptEventConsumer
Get-CimInstance -Namespace root\subscription -ClassName __FilterToConsumerBinding
```

## Installed software

32-bit and 64-bit programs are listed under different keys, and per-user installs live in HKCU, so check all three:

```powershell
$uninstallKeys = @(
    'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*'
    'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*'
    'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*'
)
Get-ItemProperty -Path $uninstallKeys -ErrorAction SilentlyContinue |
    Where-Object DisplayName |
    Select-Object DisplayName, DisplayVersion, Publisher, InstallDate, InstallLocation |
    Sort-Object InstallDate -Descending
```

Watch for remote access tools that shouldn't be there (AnyDesk, ScreenConnect, Atera, TeamViewer, ngrok) and recent installs that line up with the incident window.

## Contain (after collection)

```powershell
# 1. Back up the key, then record the value
reg export "HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Run" "E:\IR\run_backup.reg" /y
Get-ItemProperty -Path 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run' -Name '<ValueName>'

# 2. Remove the value
Remove-ItemProperty -Path 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run' -Name '<ValueName>'

# 3. Confirm it's gone (no output = removed)
Get-ItemProperty -Path 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run' -Name '<ValueName>' -ErrorAction SilentlyContinue

# 4. Remove the payload it pointed to, after hashing and preserving it
Get-FileHash -Path '<C:\path\to\payload.exe>' -Algorithm SHA256
Remove-Item -Path '<C:\path\to\payload.exe>'
Test-Path   -Path '<C:\path\to\payload.exe>'      # should be False
```

A Run entry is a **value** inside the `Run` key, not a subkey, so always address it with `-Path <key> -Name <value>`.
