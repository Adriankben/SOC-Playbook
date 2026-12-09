# Business Email Compromise (Microsoft 365)

**ATT&CK:** T1114.003 Email Forwarding Rule, T1564.008 Hide Artifacts: Email Hiding Rules, T1534 Internal Spearphishing, T1657 Financial Theft

**Triggers:** a vendor asks why their bank details changed, a user's sent items contain mail they didn't write, replies disappear, an outbound phishing wave comes from an internal account, or an Okta account compromise reached email.

## 0. Connect

```powershell
Connect-ExchangeOnline                  # mailbox and audit commands
Connect-IPPSSession                     # Purview compliance search / purge
Connect-MgGraph -Scopes 'User.Read.All', 'User.RevokeSessions.All', 'DelegatedPermissionGrant.Read.All'
```

## 1. Contain the account first

Mail is federated through Okta, so reset the account there: follow [Okta Account Compromise](Okta%20Account%20Compromise.md) step 2. Then revoke the Microsoft 365 sessions:

```powershell
Revoke-MgUserSignInSession -UserId '<user@domain>'
```

## 2. Inbox rules and forwarding

```powershell
$mbx = '<user@domain>'

# Inbox rules, including hidden ones, with the actions attackers use
Get-InboxRule -Mailbox $mbx -IncludeHidden |
    Select-Object Name, Enabled, Priority, From, SubjectContainsWords, BodyContainsWords,
        MoveToFolder, DeleteMessage, MarkAsRead, ForwardTo, ForwardAsAttachmentTo, RedirectTo

# Mailbox-level forwarding
Get-Mailbox -Identity $mbx |
    Select-Object ForwardingSmtpAddress, ForwardingAddress, DeliverToMailboxAndForward

# Delegates and Send-As
Get-MailboxPermission -Identity $mbx | Where-Object { $_.User -notlike 'NT AUTHORITY\*' }
Get-RecipientPermission -Identity $mbx | Where-Object { $_.Trustee -notlike 'NT AUTHORITY\*' }
```

`-IncludeHidden` shows rules that Outlook and the admin center don't display. Rules whose names contain characters such as `/` have been reported to stay hidden even with it, so treat the audit log in step 3 as the backstop.

Typical attacker rules: move anything containing *invoice*, *payment*, *wire*, *bank* or the vendor's name to RSS Feeds, Archive or Conversation History, mark as read, or delete. They often have names like `.`, `..` or a single letter.

## 3. Audit trail

```powershell
$start = (Get-Date).AddDays(-30)
$end   = Get-Date

# Who created or changed rules and forwarding. UpdateInboxRules covers rules made in Outlook clients.
Search-UnifiedAuditLog -StartDate $start -EndDate $end -UserIds $mbx `
    -Operations New-InboxRule, Set-InboxRule, Remove-InboxRule, UpdateInboxRules, Set-Mailbox -ResultSize 5000 |
    Select-Object CreationDate, UserIds, Operations, AuditData

# Sign-ins and mailbox access by the user
Search-UnifiedAuditLog -StartDate $start -EndDate $end -UserIds $mbx `
    -Operations UserLoggedIn, MailItemsAccessed, Send -ResultSize 5000 |
    Select-Object CreationDate, Operations, @{n='ClientIP'; e={ ($_.AuditData | ConvertFrom-Json).ClientIP }}
```

Also check for **OAuth app consents** (persistence that survives a password reset):

```powershell
$userId = (Get-MgUser -UserId $mbx).Id
Get-MgUserOauth2PermissionGrant -UserId $userId | Select-Object ClientId, Scope, ConsentType
```

## 4. Remove persistence (after exporting everything above)

```powershell
Get-InboxRule -Mailbox $mbx -IncludeHidden | Export-Clixml "E:\IR\$($mbx)_inboxrules.xml"   # keep evidence
Disable-InboxRule -Mailbox $mbx -Identity '<RuleName>'
# Remove-InboxRule -Mailbox $mbx -Identity '<RuleName>' -Confirm:$false   # once evidence is preserved

Set-Mailbox -Identity $mbx -ForwardingSmtpAddress $null -ForwardingAddress $null -DeliverToMailboxAndForward $false
```

Remove malicious delegates, and revoke unknown OAuth grants in Entra ID → Enterprise applications.

## 5. Scope the blast radius

- **Sent items / message trace:** who did the attacker email from this account? Internal phishing goes out to colleagues and vendors fast.
- **Purge** the attacker's messages from every recipient. Requires the Purview *Search And Purge* role; Organization Management alone isn't enough.

```powershell
New-ComplianceSearch -Name 'BEC-<ticket>' -ExchangeLocation All `
    -ContentMatchQuery 'from:<user@domain> AND subject:"<subject>" AND sent>=<yyyy-mm-dd>'
Start-ComplianceSearch -Identity 'BEC-<ticket>'
Get-ComplianceSearch   -Identity 'BEC-<ticket>' | Select-Object Status, Items   # check the count before purging
New-ComplianceSearchAction -SearchName 'BEC-<ticket>' -Purge -PurgeType HardDelete
Get-ComplianceSearchAction -Identity 'BEC-<ticket>_Purge' | Select-Object Status, Results
```

Barracuda Incident Response can do the same removal across mailboxes from the message log.

## 6. Money and notifications

- If a payment was sent: contact the bank's fraud department **immediately** to attempt a recall, and file with the FBI IC3 (https://www.ic3.gov/). Speed matters: recalls are most likely to succeed within the first day or two.
- Warn finance/AP and any vendor the attacker emailed. Confirm bank-detail changes by phone using a number already on file, never one from the email.
- Involve legal/compliance if mailbox content included CUI or personal data.

## 7. Document

Timeline, attacker IPs, rules found (exported), messages sent and to whom, financial impact, actions taken, and root cause.
