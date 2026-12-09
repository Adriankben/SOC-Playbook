# Accounts

**ATT&CK:** T1136 Create Account, T1098 Account Manipulation, T1078 Valid Accounts

## Local users

```powershell
# All local users with the fields that matter for triage
Get-LocalUser |
    Select-Object Name, Enabled, LastLogon, PasswordLastSet, PasswordRequired, Description, SID |
    Sort-Object LastLogon -Descending

# Enabled users only
Get-LocalUser | Where-Object Enabled
```

Look for: accounts you don't recognise, recently set passwords on old accounts, a re-enabled built-in `Administrator` or `Guest`, names ending in `$` (made to look like computer accounts), and `PasswordRequired = False`.

## Groups and admin rights

```powershell
Get-LocalGroup
Get-LocalGroupMember -Group Administrators
Get-LocalGroupMember -Group 'Remote Desktop Users'
```

`Get-LocalGroupMember` fails with an error when the group contains an orphaned SID (for example, a deleted domain account). Fall back to:

```powershell
net localgroup Administrators
```

## Who has actually used this machine

```powershell
# Profiles on disk with last use time. Shows domain users too, which Get-LocalUser does not.
Get-CimInstance Win32_UserProfile |
    Where-Object { -not $_.Special } |
    Select-Object LocalPath, SID, LastUseTime |
    Sort-Object LastUseTime -Descending
```

## Correlate with logs

Account changes are logged in the Security log; see [Logs](Logs.md):

| Event | Meaning |
|---|---|
| 4720 | User account created |
| 4722 | User account enabled |
| 4724 | Password reset attempt |
| 4732 | Member added to a security-enabled local group (e.g. Administrators) |
| 4726 | User account deleted |

## Contain (after collection)

```powershell
Disable-LocalUser -Name '<UserName>'
Remove-LocalGroupMember -Group Administrators -Member '<UserName>'
```

Disable rather than delete: deleting removes the SID mapping you need to read older logs. For domain or Okta accounts, disable the account at the source (AD / Okta), not on the host.
