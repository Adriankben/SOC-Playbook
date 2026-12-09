# AWS CloudTrail Investigation

**ATT&CK:** T1078.004 Cloud Accounts, T1098.001 Additional Cloud Credentials, T1562.008 Disable or Modify Cloud Logs, T1530 Data from Cloud Storage, T1496 Resource Hijacking

**Triggers:** GuardDuty finding, leaked access key (GitHub secret scanning, AWS Health notice), unexpected spend, a Prowler finding, or a compromised Okta user with AWS access.

## Know the limits of `lookup-events`

- Covers **management events only** from the **last 90 days**, in **one region** per call
- **One** lookup attribute per call: `EventId`, `EventName`, `ReadOnly`, `Username`, `ResourceType`, `ResourceName`, `EventSource` or `AccessKeyId`
- No data events (S3 object reads, Lambda invocations). For those, and for anything older, query the trail's S3 bucket with Athena, or use CloudTrail Lake

Run each query in every region in use. Attackers like launching resources in regions you don't normally watch.

## 1. What did this identity do?

```bash
# By access key (leaked key scenario)
aws cloudtrail lookup-events --region us-east-1 \
  --lookup-attributes AttributeKey=AccessKeyId,AttributeValue=<AKIA...> \
  --start-time 2026-12-01T00:00:00Z \
  --query 'Events[].{Time:EventTime,Event:EventName,Source:EventSource,User:Username}' --output table

# By user name
aws cloudtrail lookup-events --region us-east-1 \
  --lookup-attributes AttributeKey=Username,AttributeValue=<user> \
  --start-time 2026-12-01T00:00:00Z --output json > events_<user>.json

# Source IP and identity for each event (the details are a JSON string inside CloudTrailEvent)
jq -r '.Events[].CloudTrailEvent | fromjson |
       [.eventTime, .eventName, .sourceIPAddress, .userIdentity.arn, (.errorCode // "")] | @tsv' events_<user>.json

# Root account use (should be rare)
aws cloudtrail lookup-events --region us-east-1 --lookup-attributes AttributeKey=Username,AttributeValue=root
```

Many `AccessDenied` / `UnauthorizedOperation` errors in a short time means the attacker is enumerating permissions. `GetCallerIdentity` is usually their first call.

## 2. High-signal events

| Category | EventName |
|---|---|
| Console access | `ConsoleLogin` (check `responseElements.ConsoleLogin` and `additionalEventData.MFAUsed`) |
| New credentials | `CreateAccessKey`, `CreateUser`, `CreateLoginProfile`, `UpdateLoginProfile`, `CreateServiceSpecificCredential` |
| Privilege escalation | `AttachUserPolicy`, `PutUserPolicy`, `AttachRolePolicy`, `PutRolePolicy`, `CreatePolicyVersion`, `AddUserToGroup`, `UpdateAssumeRolePolicy` |
| Defense evasion | `StopLogging`, `DeleteTrail`, `UpdateTrail`, `PutEventSelectors`, `DeleteDetector` (GuardDuty), `DeleteFlowLogs`, `DisableSecurityHub` |
| Data exposure | `PutBucketPolicy`, `PutBucketAcl`, `DeletePublicAccessBlock`, `ModifySnapshotAttribute`, `ModifyImageAttribute`, `GetSecretValue` |
| Network | `AuthorizeSecurityGroupIngress` (look for `0.0.0.0/0`), `CreateVpcPeeringConnection` |
| Cryptomining / cost | `RunInstances` (large or GPU instance types, unusual regions), `CreateKeyPair`, `RequestSpotInstances` |

```bash
for e in StopLogging DeleteTrail CreateAccessKey CreateUser AttachUserPolicy PutBucketPolicy; do
  echo "== $e"
  aws cloudtrail lookup-events --region us-east-1 \
    --lookup-attributes AttributeKey=EventName,AttributeValue="$e" \
    --start-time 2026-12-01T00:00:00Z \
    --query 'Events[].[EventTime,Username]' --output text
done
```

## 3. Contain

Record the current state before changing it (`aws iam list-access-keys`, `aws iam list-attached-user-policies`, and so on).

```bash
# Deactivate (don't delete yet; keep it for the investigation) a leaked access key
aws iam update-access-key --user-name <user> --access-key-id <AKIA...> --status Inactive

# Remove console access
aws iam delete-login-profile --user-name <user>

# Delete attacker-created keys/users only after documenting them
aws iam list-access-keys --user-name <user>
```

- **Roles:** IAM console → role → *Revoke active sessions*. This attaches an inline deny policy for tokens issued before now, which invalidates stolen temporary credentials.
- If logging was stopped, re-enable it right away: `aws cloudtrail start-logging --name <trail>`.
- Stop or isolate attacker-launched instances. Take EBS snapshots for evidence before terminating them.
- Federated (Okta) users: also follow [Okta Account Compromise](Okta%20Account%20Compromise.md).

## 4. Recover and harden

- Rotate every credential the identity could read (Secrets Manager, Parameter Store, keys in S3/Lambda environment variables).
- Check AWS Health and the billing console for activity in unused regions; restrict regions with an SCP.
- Re-run Prowler and review GuardDuty, Security Hub and IAM Access Analyzer findings.
- Prefer SSO/role-based access over long-lived IAM user keys, and require MFA.
- **CMMC:** if the account stores or processes CUI, involve compliance for the DFARS 72-hour reporting decision.
