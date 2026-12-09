# Scheduled Tasks

**ATT&CK:** T1053.005 Scheduled Task/Job: Scheduled Task

The task **action** (what it runs) is what matters. A task called `GoogleUpdateTaskMachine` that runs `powershell -enc …` is malicious no matter what it's named.

## Enumerate

```powershell
# Non-Microsoft tasks with what they actually execute
Get-ScheduledTask |
    Where-Object TaskPath -notlike '\Microsoft\*' |
    Select-Object TaskPath, TaskName, State, Author,
        @{n='Action'; e={ ($_.Actions | ForEach-Object { "$($_.Execute) $($_.Arguments)".Trim() }) -join ' | ' }},
        @{n='RunAs';  e={ $_.Principal.UserId }}

# Microsoft folder too: attackers hide tasks there with Microsoft-looking names
Get-ScheduledTask -TaskPath '\Microsoft\*' |
    Where-Object { $_.Actions.Execute -match '(?i)powershell|cmd|mshta|rundll32|wscript|\\Users\\|\\Temp\\|\\ProgramData\\' } |
    Select-Object TaskPath, TaskName, @{n='Action'; e={ "$($_.Actions.Execute) $($_.Actions.Arguments)" }}
```

## Inspect one task

`-TaskName` matches the exact name. Use `*` for a partial match, and include `-TaskPath` when names repeat across folders.

```powershell
Get-ScheduledTask -TaskName '*<Partial>*' | Select-Object TaskPath, TaskName

Get-ScheduledTaskInfo -TaskName '<TaskName>' -TaskPath '<\Path\>' |
    Select-Object LastRunTime, LastTaskResult, NextRunTime, NumberOfMissedRuns

# Full XML definition: triggers, actions, principal, hidden flag
Export-ScheduledTask -TaskName '<TaskName>' -TaskPath '<\Path\>' |
    Out-File -FilePath "E:\IR\task_<TaskName>.xml" -Encoding utf8
```

## Hidden tasks

Tasks can be hidden from `Get-ScheduledTask` and Task Scheduler (for example by deleting the security descriptor). Compare against what's on disk and in the registry:

```powershell
Get-ChildItem "$env:SystemRoot\System32\Tasks" -Recurse -File | Select-Object FullName, LastWriteTime
Get-ChildItem 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tree' -Recurse |
    Select-Object PSChildName
```

## Logs

| Log | Event | Meaning |
|---|---|---|
| Security | 4698 / 4702 / 4699 | Task created / updated / deleted (needs *Audit Other Object Access Events*) |
| Microsoft-Windows-TaskScheduler/Operational | 106 / 140 / 141 | Task registered / updated / deleted (if the log is enabled) |
| Microsoft-Windows-TaskScheduler/Operational | 200 / 201 | Action started / completed |

## Contain (after exporting the XML)

```powershell
Disable-ScheduledTask    -TaskName '<TaskName>' -TaskPath '<\Path\>'
Unregister-ScheduledTask -TaskName '<TaskName>' -TaskPath '<\Path\>' -Confirm:$false
```

Disable first. Unregister once the investigation is done and the XML has been saved.
