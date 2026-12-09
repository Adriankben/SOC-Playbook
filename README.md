# SOC Playbook

Command references and step-by-step procedures for SOC triage and incident response: identity compromise, phishing and BEC, ransomware, Windows host investigation, malware analysis, cloud (AWS) and network analysis.

## Incident lifecycle

Each playbook follows the same order. Don't skip **Preserve**: containment commands that stop, delete or unregister things destroy evidence if they run first.

**Triage → Scope → Preserve → Contain → Eradicate → Recover → Report**

## Start here

| Situation | Playbook |
|---|---|
| User reported a phishing email | [Header Examination](Phishing/Header%20Examination.md) → [Content Examination](Phishing/Content%20Examination.md) |
| Suspicious attachment | [Attachment Analysis](Phishing/Attachment%20Analysis.md) |
| MFA push spam, impossible travel, stolen session | [Okta Account Compromise](Incident%20Playbooks/Okta%20Account%20Compromise.md) |
| Mailbox rules, payment fraud, internal phishing | [Business Email Compromise](Incident%20Playbooks/Business%20Email%20Compromise.md) |
| Files being encrypted, ransom note | [Ransomware: First Hour](Incident%20Playbooks/Ransomware%20First%20Hour.md) |
| EDR alert | [SentinelOne Alert Triage](Incident%20Playbooks/SentinelOne%20Alert%20Triage.md) |
| Suspected compromised Windows host | [Windows Investigation](Windows%20Investigation/README.md) |
| Unknown executable | [Static Analysis: Executables](Malware%20Analysis/Static%20Analysis%20-%20Executables.md) |
| Leaked AWS key, GuardDuty finding, unexpected spend | [AWS CloudTrail Investigation](Incident%20Playbooks/AWS%20CloudTrail%20Investigation.md) |
| Web server or Linux brute force | [Log Analysis](Log%20Analysis/Log%20Analysis.md) |
| Need to see live traffic or open ports | [tcpdump](Identify/tcpdump.md), [nmap](Identify/nmap.md) |

## Contents

| Section | Covers |
|---|---|
| `Incident Playbooks/` | End-to-end response for Okta compromise, BEC, ransomware, SentinelOne alerts and AWS |
| `Phishing/` | Header authentication and routing, URL and attachment analysis, response and purge |
| `Windows Investigation/` | Evidence collection, processes, network, accounts, services, scheduled tasks, registry persistence, event logs, baseline comparison, event ID reference |
| `Malware Analysis/` | Static analysis of Windows executables: identification, hashing, strings, PE structure, capabilities, reporting |
| `Log Analysis/` | Web server and Linux authentication log analysis |
| `Identify/` | Network discovery and packet capture with nmap and tcpdump |

## Conventions

- Values in `<angle brackets>` are placeholders: replace them before running.
- PowerShell examples work in Windows PowerShell 5.1 and PowerShell 7 unless a note says otherwise. Run them elevated.
- **ATT&CK:** lines map each playbook to MITRE ATT&CK technique IDs.
- Never commit real hostnames, IPs, usernames, tenant names or sample files to this repository.

## License

GPL-3.0
