# Email Header Examination

**ATT&CK:** T1566 Phishing, T1656 Impersonation

## 0. Get the original message

Analyse the full original (`.eml` / "Show original" / message source), not a forwarded copy: forwarding replaces the headers. Pull it from Barracuda (message log) or the Microsoft 365 message trace / Threat Explorer when the user can't send it as an attachment.

## 1. Read Authentication-Results first

Your own mail gateway already ran SPF, DKIM and DMARC and wrote the verdict into the `Authentication-Results` header. Start there before running any lookups yourself.

```
Authentication-Results: spf=pass (sender IP is 203.0.113.10) smtp.mailfrom=sender.example;
 dkim=pass (signature was verified) header.d=sender.example;
 dmarc=pass action=none header.from=sender.example; compauth=pass reason=100
```

| Field | What it tells you |
|---|---|
| `spf=` | Was the sending IP authorized by the **envelope** domain (`smtp.mailfrom` / Return-Path)? |
| `dkim=` and `header.d=` | Was the message signed, by which domain, and is the signature intact? |
| `dmarc=` and `header.from=` | Does the visible **From** domain align with a passing SPF or DKIM domain? |
| `compauth=` (Microsoft 365) | Microsoft's composite verdict, including implicit authentication |
| `ARC-Authentication-Results` | Results from earlier hops when the message was forwarded or went through a list |

DMARC is the one that protects the visible From address. SPF and DKIM can both pass for an attacker-owned domain while the From line shows yours.

## 2. Trace the Received chain

- Each relay adds a `Received:` header **at the top**, so read from the bottom (origin) up to the top (your server).
- The `Received` header written by **your** gateway is the first one you can trust. Everything below it can be forged by the sender.
- Note the IP that connected to your gateway. That is the real sending IP.
- `X-Originating-IP` / `X-Sender-IP`, if present, can reveal the client IP of webmail senders. Many providers strip it.

## 3. Alignment and consistency checks

- **From** vs **Return-Path** vs **Reply-To**: a Reply-To on a free-mail or different domain is a classic BEC sign.
- `Message-ID` domain doesn't match the sending infrastructure.
- Display name impersonates an executive or vendor while the address is external.
- Look-alike domains (`micros0ft.com`, `paypa1.com`, extra hyphens or TLD swaps). `dnstwist <domain>` generates and checks permutations of your own domain.
- Private IP addresses or impossible hops in the Received chain.
- Timestamps that jump backwards between hops.

## 4. Check the domain's published records

Linux / macOS:

```bash
dig +short TXT <domain> | grep -i 'v=spf1'               # SPF
dig +short TXT <selector>._domainkey.<domain>            # DKIM key (selector = s=, domain = d= in DKIM-Signature)
dig +short TXT _dmarc.<domain>                           # DMARC policy
```

Windows:

```powershell
Resolve-DnsName -Type TXT <domain> | Where-Object { $_.Strings -match 'v=spf1' }
Resolve-DnsName -Type TXT '<selector>._domainkey.<domain>'
Resolve-DnsName -Type TXT '_dmarc.<domain>'
```

`grep` isn't available in Windows PowerShell, so the Windows commands use `Where-Object` / `Select-String` instead.

DMARC `p=none` means the domain owner only monitors, so spoofed mail is still delivered. `p=quarantine` / `p=reject` mean it is enforced.

## 5. Enrich IPs and domains

| Check | Tools |
|---|---|
| Reputation | VirusTotal, AbuseIPDB, Cisco Talos, GreyNoise |
| Domain age and registrant | DomainTools WHOIS (https://whois.domaintools.com/), `whois <domain>` |
| ASN / owner of the IP | `whois <IP>`, bgp.he.net |
| Reverse DNS | `dig -x <IP>` / `Resolve-DnsName <IP>` |
| DNS across resolvers | DNSChecker |

A domain registered in the last 30 days that sends to your finance team is high-risk on its own.

## 6. Tools

- **Microsoft Message Header Analyzer (MHA)**: https://mha.azurewebsites.net/ (source: https://github.com/microsoft/MHA)
- **MXToolbox**: header analyzer, blacklist, SPF/DKIM/DMARC lookups
- **Email IOC Extractor (MalwareCube)**: pulls IPs, domains, URLs and attachment hashes out of an `.eml`
- **PhishTool**: header and IOC analysis with reporting
- **Sublime Text + Email Header package (13Cubed)**: syntax highlighting for raw headers
- **IANA Message Headers registry**: reference for what each header means

## Key takeaways

1. Start from `Authentication-Results`: your gateway's verdict.
2. Trust nothing below your own gateway's `Received` header.
3. DMARC alignment is what protects the visible From address.
4. Reply-To mismatches and new look-alike domains are stronger signals than geolocation.

Next: [Content Examination](Content%20Examination.md) for URLs and attachments.
