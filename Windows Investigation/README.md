# Windows Host Investigation

Workflow for a suspected compromised Windows host. Work top to bottom. **Collect before you change anything**: every stop, delete or unregister step in these pages destroys evidence if you run it first.

| Step | Page | Question it answers |
|---|---|---|
| 1 | [Evidence Collection](Evidence%20Collection.md) | What must be captured before the host changes? |
| 2 | [Processes](Processes.md) | What is running, who started it, from where? |
| 3 | [Network](Network.md) | What is it talking to, and which process owns the connection? |
| 4 | [Accounts](Accounts.md) | Were accounts created, enabled or given admin rights? |
| 5 | [Services](Services.md) | Was a service installed or modified for persistence? |
| 6 | [Scheduled Tasks](Scheduled%20Tasks.md) | Was a task registered for persistence? |
| 7 | [Registry](Registry.md) | Run keys, Winlogon, IFEO, WMI and other autostart locations |
| 8 | [Logs](Logs.md) | What does the event log say happened, and when? |
| 9 | [Baseline](Baseline.md) | What changed compared with a known-good host? |
| Ref | [Event ID Reference](Event%20ID%20Reference.md) | Which event IDs matter and where they live |

## Ground rules

- Run from an **elevated** PowerShell session. Many results (process paths, owners, the Security log) come back empty or partial without admin rights.
- Prefer remote collection (SentinelOne Remote Shell, `Invoke-Command`) over logging on interactively. An interactive logon with a privileged account leaves reusable credentials on a host that may already be compromised.
- Record the UTC time, hostname, your name and the ticket number at the top of your notes, and log every command you run.
- Replace placeholders such as `<HOSTNAME>`, `<PID>` and `<ServiceName>` before running a command. Never paste real internal hostnames, IPs or usernames back into this repository.

## Running a command on a remote host

`Get-Process -ComputerName` and `Get-Service -ComputerName` only exist in Windows PowerShell 5.1. They were removed in PowerShell 6+. Use remoting instead, which works in both:

```powershell
Invoke-Command -ComputerName <HOSTNAME> -ScriptBlock {
    Get-CimInstance -ClassName Win32_Process |
        Select-Object ProcessId, ParentProcessId, Name, CommandLine
}
```

This requires WinRM on the target. If WinRM is off, use the SentinelOne Remote Shell.
