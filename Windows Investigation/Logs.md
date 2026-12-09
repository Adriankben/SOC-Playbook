# Event Log Review

Reading the Security log requires an elevated session. See the [Event ID Reference](Event%20ID%20Reference.md) for what each ID means and which audit policy produces it.

## Always filter at the source

`-FilterHashtable` filters inside the event log service. Piping the whole log to `Where-Object` reads every event first, which takes minutes on a busy host.

```powershell
# Slow: reads the entire System log
# Get-WinEvent -LogName System | Where-Object Id -eq 7045

# Fast: filtered at the source
Get-WinEvent -FilterHashtable @{ LogName = 'System'; Id = 7045 } -ErrorAction SilentlyContinue |
    Select-Object TimeCreated, Message
```

## Time window

Use ISO dates (`yyyy-MM-dd`). `"06/05/2025"` means 6 May or 5 June depending on the machine's regional settings.

```powershell
$start = [datetime]'2025-06-05'
$end   = [datetime]'2025-06-21'

Get-WinEvent -FilterHashtable @{ LogName = 'Security'; StartTime = $start; EndTime = $end } |
    Group-Object Id | Sort-Object Count -Descending | Select-Object Count, Name
```

## Read event fields by name

The `Message` text is hard to filter. This turns each event's XML into named properties (`TargetUserName`, `LogonType`, `IpAddress`, …) so you can filter and export them:

```powershell
function ConvertFrom-WinEvent {
    [CmdletBinding()]
    param([Parameter(Mandatory, ValueFromPipeline)] [System.Diagnostics.Eventing.Reader.EventRecord] $Record)
    process {
        $xml = [xml]$Record.ToXml()
        $row = [ordered]@{ TimeCreated = $Record.TimeCreated; Id = $Record.Id; Computer = $Record.MachineName }
        foreach ($d in $xml.Event.EventData.Data) { if ($d.Name) { $row[$d.Name] = $d.'#text' } }
        [pscustomobject]$row
    }
}
```

## Common queries

```powershell
# Failed logons (4625): who, from where, and why
Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = 4625; StartTime = (Get-Date).AddDays(-1) } -ErrorAction SilentlyContinue |
    ConvertFrom-WinEvent |
    Group-Object TargetUserName, IpAddress, SubStatus | Sort-Object Count -Descending |
    Select-Object Count, Name

# Successful network (3) and RDP (10) logons
Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = 4624; StartTime = (Get-Date).AddDays(-1) } -ErrorAction SilentlyContinue |
    ConvertFrom-WinEvent |
    Where-Object { $_.LogonType -in '3', '10' } |
    Select-Object TimeCreated, TargetUserName, LogonType, IpAddress, WorkstationName

# Account and group changes
Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = 4720, 4722, 4724, 4728, 4732, 4756 } -ErrorAction SilentlyContinue |
    ConvertFrom-WinEvent |
    Select-Object TimeCreated, Id, SubjectUserName, TargetUserName, MemberName

# New services (7045)
Get-WinEvent -FilterHashtable @{ LogName = 'System'; Id = 7045 } -ErrorAction SilentlyContinue |
    ConvertFrom-WinEvent |
    Select-Object TimeCreated, ServiceName, ImagePath, AccountName

# Log cleared: Security (1102) and System (104)
Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = 1102 } -ErrorAction SilentlyContinue
Get-WinEvent -FilterHashtable @{ LogName = 'System';   Id = 104  } -ErrorAction SilentlyContinue

# PowerShell script block logging (4104): look for encoded, download or AMSI-bypass content
Get-WinEvent -FilterHashtable @{ LogName = 'Microsoft-Windows-PowerShell/Operational'; Id = 4104 } -MaxEvents 500 |
    Where-Object Message -match '(?i)FromBase64String|DownloadString|Invoke-Expression|IEX|AmsiUtils|-enc' |
    Select-Object TimeCreated, Message
```

## 4625 status codes

| SubStatus | Meaning |
|---|---|
| `0xC000006A` | Correct username, wrong password |
| `0xC0000064` | Username does not exist (password spraying / enumeration) |
| `0xC0000234` | Account locked out |
| `0xC0000072` | Account disabled |
| `0xC0000071` | Password expired |

## Export for the timeline

```powershell
Get-WinEvent -FilterHashtable @{ LogName = 'Security'; StartTime = $start; EndTime = $end } |
    ConvertFrom-WinEvent |
    Export-Csv "E:\IR\$env:COMPUTERNAME`_security.csv" -NoTypeInformation

# Or copy the raw .evtx files for offline analysis (Hayabusa, Chainsaw, EvtxECmd)
wevtutil epl Security "E:\IR\$env:COMPUTERNAME`_Security.evtx"
```
