# Event ID Reference

Several of these only appear if the matching audit policy is enabled (Group Policy → Advanced Audit Policy Configuration). If an ID never shows up, check the policy before concluding nothing happened.

## Security log

| ID | Event | Notes |
|---|---|---|
| 4624 | Successful logon | Check `LogonType`: 2 interactive, 3 network (SMB, PsExec), 4 batch, 5 service, 7 unlock, 9 `runas /netonly`, 10 RDP, 11 cached |
| 4625 | Failed logon | `SubStatus` gives the reason; see [Logs](Logs.md) |
| 4634 / 4647 | Logoff / user-initiated logoff | Pair with 4624 by `TargetLogonId` to get session length |
| 4648 | Logon with explicit credentials | `runas`, lateral movement with supplied credentials |
| 4672 | Special privileges assigned to new logon | Admin-equivalent logon |
| 4688 | Process created | Needs *Audit Process Creation*; command line needs the *Include command line in process creation events* policy |
| 4697 | Service installed | Needs *Audit Security System Extension* |
| 4698 / 4702 / 4699 | Scheduled task created / updated / deleted | Needs *Audit Other Object Access Events* |
| 4720 | User account created | |
| 4722 | User account enabled | |
| 4724 | Password reset attempted | |
| 4726 | User account deleted | |
| 4728 / 4732 / 4756 | Member added to global / local / universal security group | 4732 covers local Administrators |
| 4740 | Account locked out | Logged on the domain controller |
| 4768 / 4769 | Kerberos TGT / service ticket requested | DC only; many 4769 with RC4 encryption = possible Kerberoasting |
| 4771 | Kerberos pre-authentication failed | DC only; password spraying against Kerberos |
| 4776 | NTLM credential validation | DC or local SAM |
| 1102 | Security log cleared | Almost always worth escalating |

## System log

| ID | Event |
|---|---|
| 7045 | New service installed |
| 7036 | Service entered running/stopped state |
| 7040 | Service start type changed (e.g. Defender service set to disabled) |
| 104 | Event log cleared |

## Other logs

| Log | ID | Event |
|---|---|---|
| Microsoft-Windows-PowerShell/Operational | 4104 | Script block logged (decoded content of what actually ran) |
| Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational | 1149 | RDP network authentication succeeded (source IP) |
| Microsoft-Windows-TerminalServices-LocalSessionManager/Operational | 21 / 24 / 25 | RDP session logon / disconnect / reconnect |
| Microsoft-Windows-TaskScheduler/Operational | 106 / 140 / 141 / 200 | Task registered / updated / deleted / action started |
| Microsoft-Windows-Windows Defender/Operational | 1116 / 1117 | Malware detected / action taken |
| Microsoft-Windows-Windows Defender/Operational | 5001 | Real-time protection disabled |
| Microsoft-Windows-Sysmon/Operational | 1 / 3 / 11 / 13 | Process create / network connection / file create / registry value set (if Sysmon is deployed) |
