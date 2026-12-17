# SentinelOne Alert Triage

## 1. Read the alert before acting

| Field | Question |
|---|---|
| Detection engine | **Static** (file on disk matched, may never have run) or **Behavioral** (it ran and did something)? |
| Confidence | Malicious or Suspicious? Suspicious alerts are often admin tools and installers |
| Mitigation status | Was it already killed/quarantined by policy (Protect mode), or alert-only (Detect mode)? |
| Initiated by | Agent policy, a user, or a console action |
| File | Path, signer, SHA-256, first seen in the fleet, prevalence (how many endpoints) |
| Process | Command line, parent, user, storyline |
| Endpoint | Who uses it, what it's for, other recent alerts |

## 2. Investigate

- Open the **storyline / attack visualization**: what started the chain (Outlook → Word → PowerShell?), and what did it do (files, registry, network, child processes)?
- Look up the **hash** in VirusTotal and check the **signer**. A valid signature from a known vendor in its normal install path is usually benign. An unsigned binary in `AppData`/`Temp` with network activity is not.
- **Hunt across the fleet** in Deep Visibility / Event Search: the same hash, the same command line, connections to the same domain/IP. Field names differ between the legacy Deep Visibility query language and Singularity Data Lake, so use the console's query builder rather than copying old queries.
- Ask the user over a verified channel (Teams/phone, not email) whether they ran or installed it.
- **Remote Shell** (if licensed) for live response; follow [Windows Investigation](../Windows%20Investigation/README.md). **Fetch files** to collect the sample for analysis.

## 3. Act

Each mitigation level includes the ones before it:

| Action | Effect |
|---|---|
| **Kill** | Stops all processes in the threat |
| **Quarantine** | Kill + moves the threat files into an encrypted quarantine |
| **Remediate** | Quarantine + deletes the files and reverses system changes (registry, persistence) the threat made |
| **Rollback** (Windows only) | Restores changed/encrypted files from VSS snapshots; for ransomware |
| **Disconnect from Network** | Network-isolates the endpoint; console access still works |

- **True positive:** mitigate, isolate if it executed, add the hash to the **blocklist**, mark the verdict *True Positive*, scope other endpoints, and open an incident if it spread or touched credentials.
- **False positive:** mark *False Positive* with the reason. Only add an **exclusion** if it's needed, and make it as narrow as possible: hash or signer + path, never a whole folder like `C:\Users\*` or `*.exe`. Record who approved it.
- **Suspicious / undetermined:** keep it quarantined, collect the sample, and do [static analysis](../Malware%20Analysis/Static%20Analysis%20-%20Executables.md) before releasing.

## 4. Close out

Write in the alert notes: verdict, reasoning (hash, signer, behaviour, user confirmation), actions taken, and the incident/ticket link. If a detection keeps firing on the same legitimate tool, tune it with a scoped exclusion rather than closing the same alert repeatedly.
