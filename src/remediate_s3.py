import json
import os
import boto3

s3 = boto3.client("s3")
sns = boto3.client("sns")
TOPIC_ARN = os.environ.get("ALERT_TOPIC_ARN")


def _bucket_from_event(event):
    params = event.get("detail", {}).get("requestParameters") or {}
    return params.get("bucketName") or params.get("Bucket")


def lambda_handler(event, context):
    bucket = _bucket_from_event(event)
    if not bucket:
        raise ValueError("Bucket name not present in CloudTrail requestParameters; manual triage required")

    s3.put_public_access_block(
        Bucket=bucket,
        PublicAccessBlockConfiguration={
            "BlockPublicAcls": True,
            "IgnorePublicAcls": True,
            "BlockPublicPolicy": True,
            "RestrictPublicBuckets": True,
        },
    )

    if event.get("detail", {}).get("eventName") in {
        "PutBucketPolicy", "PutBucketAcl", "PutPublicAccessBlock", "DeletePublicAccessBlock"
    }:
        try:
            s3.delete_bucket_policy(Bucket=bucket)
            policy_result = "bucket policy deleted or absent"
        except s3.exceptions.NoSuchBucket:
            raise
        except Exception as exc:
            if "NoSuchBucketPolicy" in str(exc):
                policy_result = "no bucket policy existed"
            else:
                raise
    else:
        policy_result = "policy not changed"

    result = {
        "status": "remediated",
        "bucket": bucket,
        "block_public_access": "all four controls enabled",
        "policy": policy_result,
        "event_name": event.get("detail", {}).get("eventName"),
    }
    if TOPIC_ARN:
        sns.publish(
            TopicArn=TOPIC_ARN,
            Subject="S3 public-access remediation attempted",
            Message=json.dumps(result, indent=2),
        )
    return result
