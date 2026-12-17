# Processes

**ATT&CK:** T1055 Process Injection, T1036 Masquerading, T1059 Command and Scripting Interpreter, T1218 System Binary Proxy Execution (LOLBins)

Use `Get-CimInstance Win32_Process` as the main source. Unlike `Get-Process` it gives you the **command line**, **parent PID** and **creation time**, which is what you actually need to investigate.

## Enumerate

```powershell
# Full picture: PID, parent, name, path, command line, start time
Get-CimInstance -ClassName Win32_Process |
    Select-Object ProcessId, ParentProcessId, Name, ExecutablePath, CommandLine, CreationDate |
    Sort-Object CreationDate

# Owner of each process (requires admin)
Get-Process -IncludeUserName | Select-Object Id, ProcessName, UserName, Path

# One process in detail
Get-Process -Name lsass | Select-Object *
```

Wildcards: `*` matches zero or more characters. `Get-Process lsass*` matches `lsass` and anything starting with it. `-Like` needs the wildcards written out; `-Like "temp"` only matches a value that is exactly `temp`.

## Hunt

```powershell
# Running from user-writable locations
Get-CimInstance Win32_Process |
    Where-Object { $_.ExecutablePath -match '\\(Temp|AppData|Downloads|Users\\Public|ProgramData)\\' } |
    Select-Object ProcessId, Name, ExecutablePath, CommandLine

# Unsigned or badly signed executables among running processes
Get-CimInstance Win32_Process |
    Where-Object ExecutablePath |
    Select-Object -ExpandProperty ExecutablePath -Unique |
    ForEach-Object { Get-AuthenticodeSignature -FilePath $_ } |
    Where-Object Status -ne 'Valid' |
    Select-Object Status, Path

# Children of a given parent
Get-CimInstance Win32_Process -Filter "ParentProcessId = <PID>" |
    Select-Object ProcessId, Name, CommandLine

# Parent of a given process, and its full command line
$p = Get-CimInstance Win32_Process -Filter "ProcessId = <PID>"
$p | Select-Object ParentProcessId, CommandLine
Get-CimInstance Win32_Process -Filter "ProcessId = $($p.ParentProcessId)" | Select-Object Name, CommandLine
```

`-Filter` runs the query on the WMI side and is much faster than piping everything to `Where-Object`.

## What looks wrong

| Normal | Suspicious |
|---|---|
| `lsass.exe` parent is `wininit.exe`, one instance, in `System32` | Two `lsass` processes, `lsass` outside `System32`, any child process of `lsass` |
| `svchost.exe` parent is `services.exe` | `svchost.exe` with any other parent or outside `System32` |
| Office spawns nothing interesting | `winword`/`excel`/`outlook` → `powershell`, `cmd`, `wscript`, `mshta`, `rundll32`, `regsvr32` |
| Signed binaries in `Program Files` | Look-alike names: `scvhost.exe`, `lsasss.exe`, `explorer.exe` in `Temp` |
| | `powershell -enc`, `-w hidden`, `IEX`, `DownloadString`, `FromBase64String` in the command line |
| | LOLBins with network/URL arguments: `certutil -urlcache`, `bitsadmin /transfer`, `mshta http…`, `regsvr32 /i:http…` |

## Contain (after collection)

Hash and copy the binary, and save the process list and command lines (see [Evidence Collection](Evidence%20Collection.md)), **then**:

```powershell
Stop-Process -Id <PID> -Force

# Kill a process and all of its children
taskkill /PID <PID> /T /F
```

In SentinelOne, prefer *Kill* / *Quarantine* on the threat: it acts on the whole storyline and keeps a record.
