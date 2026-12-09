# Network

**ATT&CK:** T1071 Application Layer Protocol (C2), T1021 Remote Services (lateral movement), T1571 Non-Standard Port

## Connections with owning process

```powershell
# All TCP connections with process name. PID 0/4 and exited processes return no name instead of an error.
Get-NetTCPConnection |
    Select-Object LocalAddress, LocalPort, RemoteAddress, RemotePort, State, OwningProcess, CreationTime,
        @{n='Process'; e={ (Get-Process -Id $_.OwningProcess -ErrorAction SilentlyContinue).ProcessName }} |
    Sort-Object CreationTime |
    Format-Table -AutoSize

# Established outbound connections to non-private addresses only
Get-NetTCPConnection -State Established |
    Where-Object { $_.RemoteAddress -notmatch '^(10\.|172\.(1[6-9]|2\d|3[01])\.|192\.168\.|127\.|::1$|fe80:)' } |
    Select-Object RemoteAddress, RemotePort, OwningProcess, CreationTime

# Listening TCP ports
Get-NetTCPConnection -State Listen | Select-Object LocalAddress, LocalPort, OwningProcess

# UDP endpoints (often forgotten; DNS tunnels and some RATs use UDP)
Get-NetUDPEndpoint | Select-Object LocalAddress, LocalPort, OwningProcess, CreationTime
```

## Pivot

```powershell
# Connections to a specific IP of interest
Get-NetTCPConnection -RemoteAddress <IP> |
    Select-Object CreationTime, LocalAddress, LocalPort, RemoteAddress, RemotePort, OwningProcess, State

# Which process is listening on a port
Get-NetTCPConnection -State Listen -LocalPort <Port> | Select-Object OwningProcess

# Which ports a process is listening on
Get-NetTCPConnection -State Listen -OwningProcess <PID> | Select-Object LocalAddress, LocalPort

# Process details for a PID
Get-CimInstance Win32_Process -Filter "ProcessId = <PID>" | Select-Object Name, ExecutablePath, CommandLine
```

## Other network state worth capturing

```powershell
Get-DnsClientCache | Select-Object Entry, Data, TimeToLive      # recent lookups, including C2 domains
Get-Content "$env:SystemRoot\System32\drivers\etc\hosts"        # hosts-file tampering
Get-NetNeighbor -State Reachable                                # ARP cache
Get-SmbSession                                                  # who is connected to this host's shares
Get-SmbConnection                                               # shares this host is connected to
Get-NetFirewallRule -Enabled True -Direction Inbound |
    Where-Object { -not $_.DisplayGroup } |
    Select-Object DisplayName, Action, Profile                  # custom inbound rules an attacker may have added
netsh winhttp show proxy                                        # system proxy redirection
```

Legacy alternative (admin): `netstat -anob` shows connections with the executable name.

## What looks wrong

- Long-lived connections or regular check-ins to rare external IPs (beaconing)
- `powershell`, `rundll32`, `mshta`, `regsvr32`, Office apps or `notepad` with external connections
- Listeners on high or unusual ports that weren't in the [baseline](Baseline.md)
- Inbound RDP (3389), SMB (445) or WinRM (5985/5986) from other workstations: possible lateral movement
