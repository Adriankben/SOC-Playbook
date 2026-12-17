# Okta Account Compromise

**ATT&CK:** T1078.004 Valid Accounts: Cloud Accounts, T1621 MFA Request Generation, T1539 Steal Web Session Cookie, T1556 Modify Authentication Process

**Triggers:** user reports push notifications they didn't request, Okta ThreatInsight / behavior alert, impossible travel, a sign-in from a new country or hosting provider, a phishing click where credentials were entered.

## 1. Scope (Okta Admin → Reports → System Log)

Okta keeps System Log events for 90 days, so export what you need early.

```
actor.alternateId eq "<user@domain>"
```

Then narrow down with these event types:

| Event type | What it shows |
|---|---|
| `user.session.start` | Sign-in (check outcome, IP, geo, ASN, user agent) |
| `user.authentication.auth_via_mfa` | MFA attempt; `outcome.result eq "FAILURE"` repeated = attack in progress |
| `system.push.send_factor_verify_push` | A push was sent to the user |
| `user.mfa.okta_verify.deny_push` | User tapped "No, it's not me". Several in a row = MFA fatigue |
| `user.authentication.sso` | User (or attacker) opened an app through SSO: what did they access? |
| `user.mfa.factor.activate` / `user.mfa.factor.deactivate` | MFA device added or removed. Attackers enroll their own device |
| `user.account.update_password` / `user.account.reset_password` | Password changed |
| `policy.evaluate_sign_on` | Which sign-on policy rule allowed or denied the attempt |
| `security.threat.detected` | ThreatInsight flagged the source IP |

**Admin-level compromise** (an admin account is involved): also check `user.account.privilege.grant` (admin role granted), `system.api_token.create`, `user.session.impersonation.initiate`, `policy.lifecycle.update` / `policy.rule.update`, `zone.update` (network zone changed to allow attacker IPs), and new app or IdP integrations.

### What to look at in each event

- `client.ipAddress`, `client.geographicalContext`, `securityContext.asOrg` / `isProxy`: VPS/hosting ASNs, anonymizing proxies and Tor are strong signals
- `client.userAgent`: an unusual OS/browser or a scripting library
- `debugContext.debugData.behaviors`: Okta's own flags such as *New Geo-Location*, *New Device*, *New IP*, *Velocity*
- **Session hijack:** the same session (`authenticationContext.externalSessionId`) used from two different IPs/ASNs with no new MFA. That means a stolen session cookie, and a password reset alone won't stop it

## 2. Contain

Do these in order, and record the time of each:

1. **Clear user sessions**, including OAuth tokens: Admin → Directory → People → user → *More Actions* → *Clear User Sessions*. API: `DELETE /api/v1/users/{userId}/sessions?oauthTokens=true`
2. **Reset MFA factors** (removes any device the attacker enrolled), then **reset the password**
3. **Suspend** the user if activity is ongoing or the user can't be reached to confirm
4. **Revoke downstream sessions.** Clearing the Okta session doesn't end sessions that apps already issued:
   - Microsoft 365: `Revoke-MgUserSignInSession -UserId <user@domain>` (Microsoft Graph PowerShell)
   - AWS: revoke active role sessions (see [AWS CloudTrail Investigation](AWS%20CloudTrail%20Investigation.md))
   - Other SSO apps: sign the user out or rotate their app tokens where the app supports it
5. If an attacker IP is confirmed, add it to a **blocked network zone**

## 3. Investigate what the attacker did

- Which apps did they open (`user.authentication.sso`)? Follow each one: email ([Business Email Compromise](Business%20Email%20Compromise.md)), AWS ([CloudTrail](AWS%20CloudTrail%20Investigation.md)), file shares (Varonis), VPN.
- Did they change anything in Okta (factors, profile, recovery email or phone)?
- Did the same IP / ASN / user agent target other users? Search the System Log by `client.ipAddress eq "<IP>"`.

## 4. Recover and harden

- Re-enroll the user's MFA in person or over a verified call, not by email.
- Move the user (or everyone) to phishing-resistant factors: Okta FastPass or FIDO2/WebAuthn. Enable **number challenge** on Okta Verify push.
- Review sign-on policies: block sign-ins from anonymizing proxies and from countries you don't operate in.

## 5. Document

Timeline (UTC), source IPs/ASNs, apps accessed, data touched, containment times, root cause (phish, reuse, MFA fatigue, session theft), and follow-up actions.
