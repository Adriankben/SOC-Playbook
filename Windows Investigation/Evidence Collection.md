# Evidence Collection

Capture volatile data first, in order of volatility (RFC 3227): memory → network state → running processes → disk artifacts → logs. Rebooting, running a full AV scan or "cleaning up" before this step destroys the most useful evidence.

## 1. Contain without losing state

- **Network-isolate, don't power off.** In SentinelOne use *Disconnect from Network*: the endpoint keeps talking to the console so you can still run Remote Shell and fetch files.
- Do not reboot. Memory holds injected code, decrypted payloads, network connections and sometimes ransomware keys.

## 2. Capture memory

Write to external media or a network share, not the suspect disk, so you don't overwrite deleted data.

| Tool | Example |
|---|---|
| Magnet RAM Capture | GUI; choose an output path on external media |
| WinPmem | `winpmem_mini_x64.exe E:\IR\<HOSTNAME>_mem.raw` |
| DumpIt (Magnet/Comae) | Run elevated; writes a `.dmp` next to the binary |

## 3. Triage collection

```powershell
# KAPE: collect the standard triage artifact set (event logs, registry hives, prefetch, $MFT, browser history, etc.)
.\kape.exe --tsource C: --target KapeTriage --tdest E:\IR\<HOSTNAME>\kape
```

Velociraptor offline collectors are a good alternative when you need to collect from many hosts.

## 4. Quick live snapshot (when you can't run KAPE)

```powershell
$out = 'E:\IR\{0}_{1:yyyyMMdd_HHmmss}' -f $env:COMPUTERNAME, (Get-Date).ToUniversalTime()
New-Item -ItemType Directory -Path $out -Force | Out-Null

Get-CimInstance Win32_Process |
    Select-Object ProcessId, ParentProcessId, Name, ExecutablePath, CommandLine, CreationDate |
    Export-Csv "$out\processes.csv" -NoTypeInformation
Get-NetTCPConnection |
    Select-Object LocalAddress, LocalPort, RemoteAddress, RemotePort, State, OwningProcess, CreationTime |
    Export-Csv "$out\tcp.csv" -NoTypeInformation
Get-NetUDPEndpoint |
    Select-Object LocalAddress, LocalPort, OwningProcess, CreationTime |
    Export-Csv "$out\udp.csv" -NoTypeInformation
Get-DnsClientCache | Export-Csv "$out\dnscache.csv" -NoTypeInformation
Get-CimInstance Win32_Service |
    Select-Object Name, State, StartMode, StartName, ProcessId, PathName |
    Export-Csv "$out\services.csv" -NoTypeInformation
Get-ScheduledTask |
    Select-Object TaskPath, TaskName, State, Author,
        @{n='Actions'; e={ ($_.Actions | ForEach-Object { "$($_.Execute) $($_.Arguments)".Trim() }) -join ' | ' }} |
    Export-Csv "$out\tasks.csv" -NoTypeInformation

# Hash everything you collected so you can prove it wasn't altered
Get-ChildItem $out -File | Get-FileHash -Algorithm SHA256 |
    Export-Csv "$out\_hashes.csv" -NoTypeInformation
```

## 5. Preserve suspicious files before removing them

```powershell
$file = '<C:\path\to\suspicious.exe>'
Get-FileHash -Path $file -Algorithm SHA256
Get-AuthenticodeSignature -FilePath $file | Select-Object Status, SignerCertificate
# Copy into a password-protected archive (password "infected" by convention) so AV doesn't eat it
```

## 6. Chain of custody

For every item record: what it is, SHA-256, who collected it, when (UTC), from which host, and where it is stored.

> **CMMC / DFARS 252.204-7012:** if the host processes CUI, cyber incidents must be reported to DoD within 72 hours, and images of affected systems must be kept for at least 90 days. Loop in your compliance lead early.
