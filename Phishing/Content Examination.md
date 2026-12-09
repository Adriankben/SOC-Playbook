# Content Examination (URLs and Attachments)

**ATT&CK:** T1566.001 Spearphishing Attachment, T1566.002 Spearphishing Link, T1204 User Execution

## Step 1: Extract indicators safely

- Pull URLs, attachment names and hashes from the original `.eml` (Email IOC Extractor, or view source). Don't click links and don't open attachments on your workstation.
- Defang before pasting into tickets or chat: `hxxps://login-micros0ft[.]com/…`.
- Decode wrapped links (Barracuda link protection, Microsoft Safe Links) to get the real destination. CyberChef's *URL Decode* helps.
- **QR codes** in images or PDFs: decode them without a phone (CyberChef *Parse QR Code*, or `zbarimg image.png`).

## Step 2: Reputation (passive, nothing uploaded)

| Tool | Use |
|---|---|
| VirusTotal (https://www.virustotal.com/) | URL, domain and **hash** lookups |
| URLhaus (https://urlhaus.abuse.ch/) | Known malware distribution URLs |
| PhishTank (https://www.phishtank.com/) | Community-reported phishing URLs |
| URLVoid (https://www.urlvoid.com/) | Domain reputation across blocklists |
| URL2Ping (https://url2ping.com/) | Check whether a URL or IP is live without visiting it |
| SentinelOne Deep Visibility | Has any endpoint already contacted this domain or run this hash? |

Look up the attachment's SHA-256 rather than uploading the file. File hashing commands:

| Platform | Command |
|---|---|
| PowerShell | `Get-FileHash -Path '<file>' -Algorithm SHA256` |
| CMD | `certutil -hashfile "<file>" SHA256` |
| Linux / macOS | `sha256sum <file>` |
| OpenSSL | `openssl dgst -sha256 <file>` |

Replace `SHA256` with `MD5` or `SHA1` when a source only accepts those. SHA-256 is preferred because MD5 and SHA-1 have practical collisions.

## Step 3: Detonate (only if needed)

| Tool | Notes |
|---|---|
| URLScan.io (https://urlscan.io/) | Set visibility to **Unlisted** or **Private**. Public scans can be searched by anyone, including the attacker, and phishing URLs often carry the victim's email address or a session token. |
| Any.Run (https://any.run/) | Interactive. Free-tier tasks are public. |
| Hybrid Analysis (https://www.hybrid-analysis.com/) | Submissions are shared publicly. |
| Joe Sandbox Cloud (https://www.joesandbox.com/) | Detailed reports; free tier is public. |
| WannaBrowser (https://www.wannabrowser.net/) | Fetch a URL with a chosen user agent and see the raw response without rendering it |
| CyberChef (https://gchq.github.io/CyberChef/) | Decode obfuscated HTML, JavaScript, Base64 |

Don't upload attachments that may contain company data, or that look targeted at your organization, to public sandboxes without approval.

## Current delivery tricks to recognize

- **HTML attachments** that build the payload in the browser (HTML smuggling): look for `atob(`, `Blob`, `msSaveOrOpenBlob`, `URL.createObjectURL`, or a large Base64 string
- **SVG attachments** containing JavaScript or a redirect
- **Container files** (ISO, IMG, VHD, password-protected ZIP/7z with the password in the email body) holding LNK, JS, VBS or EXE files
- **OneNote (`.one`)** files with an embedded script behind a fake "click to view" button
- **QR codes** (quishing) that move the click to an unmanaged phone
- **Legitimate services** hosting the payload: SharePoint/OneDrive, Google Docs, Dropbox, DocuSign, Canva

For attachment internals see [Attachment Analysis](Attachment%20Analysis.md).

## Step 4: Respond, report and document

1. **Scope:** find every recipient (Barracuda message log, M365 message trace / Threat Explorer) and who clicked (proxy, DNS or EDR logs; Barracuda link-protection click logs).
2. **Purge** the message from all mailboxes: Barracuda Incident Response, or Microsoft Purview (`New-ComplianceSearch` + `New-ComplianceSearchAction -Purge`; see [Business Email Compromise](../Incident%20Playbooks/Business%20Email%20Compromise.md)).
3. **Block** the sender, domain, URLs and hashes in Barracuda, the web filter/DNS and SentinelOne.
4. **If credentials were entered:** reset the password, reset MFA factors and clear sessions in Okta, then check for mailbox rules and new MFA devices. Follow [Okta Account Compromise](../Incident%20Playbooks/Okta%20Account%20Compromise.md).
5. **If an attachment ran:** isolate the host in SentinelOne and follow [Windows Investigation](../Windows%20Investigation/README.md).
6. **Document:** every URL, file and hash investigated (defanged); reputation and sandbox results; screenshots of the lure and landing page; recipients and clickers; actions taken; recommended follow-up such as user notification or awareness training.
