# Ransomware: First Hour

**ATT&CK:** T1486 Data Encrypted for Impact, T1490 Inhibit System Recovery, T1021 Remote Services, T1567 Exfiltration Over Web Service

The goal of the first hour is to **stop the spread and protect backups** without destroying evidence. Escalate to the IR lead and management straight away. This is not a single-analyst incident.

## Minute 0–15: Stop the spread

1. **Isolate, don't power off.** SentinelOne → endpoint → *Disconnect from Network*. Memory may hold the encryption key and the attacker's tooling, and powering off loses it.
2. Isolate every endpoint showing encryption activity, ransom notes or the same storyline/hash.
3. If spread is fast and hosts can't be isolated one by one: block SMB (445), RDP (3389) and WinRM between workstation VLANs at the firewall/Meraki, or disconnect the affected segment.
4. **Protect backups:** take backup repositories offline or confirm they're immutable, and change the backup admin credentials. Attackers go after backups first.
5. Do **not** contact the attacker, pay, or delete the ransom note.

## Minute 15–30: Scope

```powershell
# Signs of recovery inhibition (on a host, or search for these command lines in SentinelOne)
#   vssadmin delete shadows /all /quiet
#   wmic shadowcopy delete
#   wbadmin delete catalog -quiet
#   bcdedit /set {default} recoveryenabled no

# Are shadow copies still present?
vssadmin list shadows

# Ransom notes and recently modified files on a share or disk
Get-ChildItem -Path '<D:\Share>' -Recurse -File -ErrorAction SilentlyContinue |
    Where-Object { $_.LastWriteTime -gt (Get-Date).AddHours(-6) } |
    Group-Object Extension | Sort-Object Count -Descending | Select-Object -First 10 Count, Name
```

- In SentinelOne, open the threat's **storyline** to find patient zero and the initial access (phishing attachment, RDP, VPN, vulnerable server).
- Hunt the ransomware hash and tool names (PsExec, Rclone, AnyDesk, Cobalt Strike indicators) across the fleet in Deep Visibility.
- Varonis: which accounts are generating mass file modifications on file shares?
- Identify the accounts the attacker used, especially admin, service and backup accounts.

## Minute 30–45: Credentials and access

- Disable the compromised accounts (AD and Okta). If a domain admin is suspected, plan a coordinated reset, including the `krbtgt` account (reset it twice) once the attacker is out.
- Revoke VPN sessions and remote-access tools the attacker used.
- Block IOCs (hashes, C2 domains/IPs) in SentinelOne, DNS/web filter and firewall.

## Minute 45–60: Preserve and report

- Memory and triage collection from patient zero and one or two encrypted hosts ([Evidence Collection](../Windows%20Investigation/Evidence%20Collection.md)).
- Photograph or copy the ransom note, and record the file extension and attacker contact details.
- Identify the strain with ID Ransomware (https://id-ransomware.malwarehunterteam.com/) using the note or an encrypted sample, then check No More Ransom (https://www.nomoreransom.org/) for a free decryptor.
- **Notify:** legal, cyber-insurance carrier (often required *before* engaging outside IR), and law enforcement (FBI field office / IC3, CISA at https://www.cisa.gov/report).
- **CMMC / DFARS 252.204-7012:** if systems handling CUI are affected, report to DoD via https://dibnet.dod.mil within 72 hours, and preserve images of affected systems for at least 90 days.

## Recovery (after containment is confirmed)

- SentinelOne *Rollback* restores files from VSS snapshots on Windows endpoints, if the shadow copies survived.
- Rebuild rather than clean servers where the attacker had admin access.
- Restore from backups that have been checked as clean, and scan restored data before reconnecting.
- Reconnect in stages while monitoring closely for re-infection.
