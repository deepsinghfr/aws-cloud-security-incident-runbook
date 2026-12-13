# AWS Cloud Security Incident Response Runbook

A lab-oriented AWS security monitoring and automated remediation project. It demonstrates incident response for accidental S3 public exposure and overly permissive EC2 security-group ingress.

## What is included

- `runbooks/incident-response.md`: detection, analysis, containment, eradication, recovery, evidence handling, escalation and manual fallback procedures.
- `infrastructure/template.yaml`: SAM/CloudFormation monitoring stack with a lab bucket, SNS notifications, EventBridge rules, and three Lambda functions.
- `src/alert.py`: sends structured notifications for suspicious CloudTrail API activity.
- `src/remediate_s3.py`: enables S3 Block Public Access and removes the bucket policy.
- `src/remediate_sg.py`: revokes SSH/RDP ingress from the entire internet.
- `tests/`: basic unit tests for the remediation handlers.

## Safety notice

This is a teaching lab, not a production security control. `CreatePublicLabBucket` defaults to `false`; enable it only in a dedicated disposable AWS test account with no sensitive data. Never upload real data. Account-level S3 Block Public Access settings may prevent the deliberately public bucket policy from being created.

Automated remediation can disrupt workloads. Test with `EnableAutoRemediation=false` first, review IAM scope and change-control requirements, and use a documented exception process before production use.

## Architecture

CloudTrail management API events → EventBridge → alert Lambda → SNS email subscription.

When `EnableAutoRemediation=true`, the same event patterns invoke S3 and security-group remediation Lambdas. CloudTrail management events are delivered to EventBridge. S3 object-level data events are not enabled by this template; enable them separately if object access attribution is required.

## Deploy

Prerequisites: AWS CLI, AWS SAM CLI, a configured non-root AWS identity, and a supported AWS Region.

1. Review `infrastructure/template.yaml`.
2. Build and deploy from the repository root:

   ```bash
   sam build --template-file infrastructure/template.yaml
   sam deploy --guided --template-file .aws-sam/build/template.yaml
   ```

3. During guided deployment, set stack name, region, `AlertEmail`, and `EnableAutoRemediation=false`. Confirm IAM role creation. Keep `CreatePublicLabBucket=false` for the first deployment.
4. Confirm the SNS subscription from your email inbox.
5. Review stack outputs and CloudWatch log groups.
6. After validating alert-only mode, redeploy with `EnableAutoRemediation=true` in the isolated lab account.
7. To create the deliberately vulnerable bucket, set `CreatePublicLabBucket=true` only in a disposable test account. Account-level S3 Block Public Access may still deny the public bucket policy.

## Test scenarios

- S3: change a bucket policy or ACL to permit public access. Verify the SNS alert. In auto-remediation mode, verify public access is blocked and the bucket policy is removed.
- Security group: authorize TCP 22 or 3389 from `0.0.0.0/0` or `::/0`. Verify the alert and, in auto-remediation mode, rule revocation.
- Lambda failure: temporarily deny a remediation permission in a non-production test stack; verify the alert still arrives and follow manual steps in the runbook.

CloudTrail/EventBridge delivery is asynchronous. Do not use this lab as a real-time prevention boundary.

## Run unit tests

```bash
python -m pip install -r requirements-dev.txt
pytest -q
```

## Cleanup

```bash
aws cloudformation delete-stack --stack-name YOUR-STACK-NAME
```

Delete deployment artifacts separately if applicable. Review the lab bucket before cleanup.

## AWS documentation

- EventBridge and CloudTrail API events: https://docs.aws.amazon.com/eventbridge/latest/userguide/eb-service-event-cloudtrail.html
- EventBridge rules for API calls: https://docs.aws.amazon.com/eventbridge/latest/userguide/eb-log-api-call.html
- S3 CloudTrail logging and data events: https://docs.aws.amazon.com/AmazonS3/latest/userguide/cloudtrail-logging.html
- S3 Block Public Access: https://docs.aws.amazon.com/AmazonS3/latest/userguide/access-control-block-public-access.html
- EC2 security-group rules: https://docs.aws.amazon.com/vpc/latest/userguide/security-group-rules.html
