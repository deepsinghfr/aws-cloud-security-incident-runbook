# Incident Response Runbook: Suspected Public S3 Bucket Exposure

**Severity:** High by default; Critical if sensitive/customer/regulatory data may have been exposed.
**Scope:** AWS S3 bucket policy/ACL/public-access configuration changes, with an additional playbook for internet-exposed SSH/RDP security-group ingress.
**Incident commander:** On-call cloud security lead.
**System owner:** Application/data owner for the affected bucket or VPC workload.

## 1. Preparation

- Maintain an asset inventory mapping buckets, security groups, owners, data classifications and business criticality.
- Enable CloudTrail management-event delivery to EventBridge. Enable S3 object-level data events for buckets requiring object-access attribution; data events are not enabled by default and may incur additional charges.
- Route SNS alerts to an actively monitored security mailbox/on-call channel.
- Keep an approved exception register for public websites, vendor IP ranges, bastion hosts and other intentional exposures.
- Ensure responders have least-privilege break-glass roles, MFA, and documented approval authority.
- Preserve logs centrally with restricted deletion permissions and a defined retention period.
- Test alert delivery and remediation in a disposable account before production use.

## 2. Detection

### Primary signals

EventBridge watches CloudTrail API calls including:
- S3: `PutBucketPolicy`, `PutBucketAcl`, `PutPublicAccessBlock`, `DeletePublicAccessBlock`.
- EC2: `AuthorizeSecurityGroupIngress`, `ModifySecurityGroupRules`.

The alert Lambda sends an SNS message containing event name, timestamp, actor identity, source IP, region, affected resource identifiers, request ID and remediation mode.

### Triage trigger

Treat a successful policy/ACL change as suspicious until the owner and change record confirm it is expected. Escalate immediately if:
- A bucket policy grants `Principal: *` access to `s3:GetObject`, `s3:ListBucket`, or write actions.
- Public access block controls were disabled.
- An ACL grants public read/write.
- A security group permits SSH (22) or RDP (3389) from `0.0.0.0/0` or `::/0`.
- The change was made by an unknown principal, unusual role, unexpected source IP, or outside an approved change window.

## 3. Analysis

1. Acknowledge the alert and record incident ID, UTC detection time, responder and severity.
2. Identify the affected bucket/security group from `detail.requestParameters`, `detail.responseElements`, and `resources`.
3. Identify the actor using `userIdentity` (principal ARN, session issuer, access key ID where present), source IP, user agent, MFA context and session context.
4. Correlate the event with CloudTrail Event history, change tickets, deployment pipelines, IAM activity and related alerts.
5. For S3, inspect `GetBucketPolicyStatus`, `GetBucketPolicy`, `GetBucketAcl`, `GetPublicAccessBlock`; bucket ownership, classification, access points, website hosting and cross-account policy dependencies; and S3 access logs/data events where enabled.
6. Determine exposure window: earliest public configuration change to verified containment.
7. Determine whether objects were accessed or downloaded. Absence of data-event logging means object-level access cannot be conclusively ruled out.
8. For security groups, identify attached ENIs/instances, listening services, flow logs, host authentication logs and workload owner.
9. Preserve original event JSON and relevant logs in a restricted evidence location. Record SHA-256 hashes for exported evidence; do not edit originals.

## 4. Containment

### Automated path

If `EnableAutoRemediation=true`, the playbook attempts to:
- S3: enable all four Block Public Access settings and delete the bucket policy.
- Security group: revoke unrestricted SSH/RDP ingress rules.

Verify the resulting configuration independently. An invocation success log is not proof that all exposure paths are closed.

### Manual S3 containment

1. Confirm bucket owner and business impact. If immediate public exposure is confirmed, use the incident commander’s emergency authority; notify the data owner in parallel.
2. Enable all account/bucket Block Public Access controls as appropriate:
   ```bash
   aws s3api put-public-access-block --bucket BUCKET \
     --public-access-block-configuration \
     BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true
   ```
3. If approved, remove the public bucket policy:
   ```bash
   aws s3api delete-bucket-policy --bucket BUCKET
   ```
4. Review and remove public ACL grants only after confirming ownership and intended access:
   ```bash
   aws s3api get-bucket-acl --bucket BUCKET
   ```
5. Check access points, access point policies, Object Lambda access points, website endpoints, replication destinations and cross-account access.
6. If exposure cannot be closed quickly, coordinate a controlled application shutdown or temporary bucket access restriction with the service owner.

### Manual security-group containment

1. Confirm affected security group and attached resources.
2. Preserve current rules for evidence.
3. Revoke only the unrestricted ingress rule(s), for example:
   ```bash
   aws ec2 revoke-security-group-ingress \
     --group-id sg-xxxxxxxx \
     --protocol tcp --port 22 --cidr 0.0.0.0/0
   ```
4. For IPv6, revoke `::/0`. Replace broad access with an approved VPN, bastion, SSM Session Manager, or trusted CIDR.
5. Verify application health and alternate access paths.

## 5. Eradication

1. Remove unauthorized bucket policy statements, ACL grants, access-point policies and public website settings.
2. Restore S3 Block Public Access at both bucket and account level according to policy.
3. Remove unauthorized security-group rules and investigate any other broad ingress/egress rules.
4. Rotate or revoke exposed credentials, access keys, tokens and sessions if compromise is suspected.
5. Disable compromised IAM users/roles or revoke sessions using the approved identity response procedure.
6. Patch vulnerable workloads, remove persistence, review startup scripts and inspect host telemetry if an exposed service may have been accessed.
7. Search for similar misconfigurations across accounts/regions using AWS Config, Security Hub or approved inventory tooling.

## 6. Recovery

1. Confirm the bucket policy and ACL are least-privilege and public access is blocked.
2. Restore required application access using explicit principals, VPC endpoints, CloudFront Origin Access Control or narrowly scoped CIDRs as appropriate.
3. Restore security-group connectivity using approved source ranges and documented ports.
4. Run application, data-integrity and authentication tests with the service owner.
5. Monitor CloudTrail, S3 access telemetry, VPC Flow Logs, GuardDuty and application logs for recurrence.
6. Obtain sign-off from the incident commander, data owner and service owner before closing.
7. Document residual risk and any accepted exceptions.

## 7. Manual fallback when automation fails

- Confirm Lambda invocation, duration, error and throttling in CloudWatch Logs and EventBridge metrics.
- Check the Lambda execution role, resource scope, region, API throttling and whether the event included the expected resource identifier.
- Do not repeatedly retry destructive actions without understanding partial completion.
- Use the manual S3 or security-group procedures above under incident commander authority.
- If the resource cannot be identified safely, do not guess. Escalate to the cloud platform owner and preserve the alert/event payload.
- If remediation would interrupt a critical workload, apply a temporary compensating control (for example, restrict network access at a perimeter control) while obtaining owner approval.
- Record every manual command, operator, timestamp, before/after state and approval.

## 8. Communications and closure

- Notify security operations, cloud platform, application/data owner, privacy/legal and customer communications teams as required by policy and jurisdiction.
- Do not make unsupported claims about whether data was accessed.
- Close only after exposure is contained, evidence is preserved, recovery is validated, and corrective actions have owners and due dates.
- Conduct a post-incident review within the organization’s defined SLA. Track root cause, detection latency, exposure duration, remediation latency, missed telemetry and automation gaps.

## Decision points

| Condition | Response |
|---|---|
| Expected change with approved ticket and verified scope | Record as authorized; tune exception carefully |
| Public exposure confirmed, data sensitivity unknown | High severity; contain and investigate |
| Sensitive data or confirmed unauthorized access | Critical; activate privacy/legal and breach process |
| Automation success but public path remains | Treat as failed containment; manual response |
| Automation may break production access | Incident commander + service owner decide compensating control |
| No S3 data-event telemetry during exposure | State access attribution is incomplete; do not infer no access |
