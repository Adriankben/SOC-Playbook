# Baseline Comparison

Capture a baseline from a known-good host built from the same image, then compare the suspect host against it. Compare **structured data** (CSV) on stable fields only. Comparing `Get-Service` text output flags every service that merely started or stopped, which buries the real changes.

## 1. Capture (run on the known-good host, and again on the suspect host)

```powershell
$OutDir = 'C:\IR\baseline'    # use C:\IR\live on the suspect host

New-Item -ItemType Directory -Path $OutDir -Force | Out-Null

Get-CimInstance Win32_Service |
    Select-Object Name, PathName, StartMode, StartName |
    Sort-Object Name |
    Export-Csv "$OutDir\services.csv" -NoTypeInformation

Get-ScheduledTask |
    Select-Object TaskPath, TaskName,
        @{n='Action'; e={ ($_.Actions | ForEach-Object { "$($_.Execute) $($_.Arguments)".Trim() }) -join ' | ' }} |
    Sort-Object TaskPath, TaskName |
    Export-Csv "$OutDir\tasks.csv" -NoTypeInformation

Get-LocalUser |
    Select-Object Name, Enabled, SID |
    Sort-Object Name |
    Export-Csv "$OutDir\users.csv" -NoTypeInformation

Get-LocalGroupMember -Group Administrators -ErrorAction SilentlyContinue |
    Select-Object Name, ObjectClass, PrincipalSource |
    Sort-Object Name |
    Export-Csv "$OutDir\admins.csv" -NoTypeInformation

Get-NetTCPConnection -State Listen |
    Select-Object LocalAddress, LocalPort,
        @{n='Process'; e={ (Get-Process -Id $_.OwningProcess -ErrorAction SilentlyContinue).ProcessName }} |
    Sort-Object LocalPort -Unique |
    Export-Csv "$OutDir\listeners.csv" -NoTypeInformation
```

## 2. Compare

```powershell
$base = 'C:\IR\baseline'          # known-good
$live = 'C:\IR\live'              # suspect host

Compare-Object (Import-Csv "$base\services.csv")  (Import-Csv "$live\services.csv")  -Property Name, PathName, StartMode, StartName
Compare-Object (Import-Csv "$base\tasks.csv")     (Import-Csv "$live\tasks.csv")     -Property TaskPath, TaskName, Action
Compare-Object (Import-Csv "$base\users.csv")     (Import-Csv "$live\users.csv")     -Property Name, Enabled
Compare-Object (Import-Csv "$base\admins.csv")    (Import-Csv "$live\admins.csv")    -Property Name
Compare-Object (Import-Csv "$base\listeners.csv") (Import-Csv "$live\listeners.csv") -Property LocalPort, Process
```

## Reading the output

| SideIndicator | Meaning |
|---|---|
| `=>` | On the suspect host but not in the baseline: **new**, investigate first |
| `<=` | In the baseline but missing from the suspect host: removed or disabled (e.g. a security agent stopped) |

Some differences are normal (different installed software, patch level), so verify each one rather than treating every line as malicious.
