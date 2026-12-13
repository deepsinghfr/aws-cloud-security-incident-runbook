import json
import os
import boto3

sns = boto3.client("sns")
TOPIC_ARN = os.environ["ALERT_TOPIC_ARN"]


def lambda_handler(event, context):
    detail = event.get("detail", {})
    identity = detail.get("userIdentity", {})
    session = identity.get("sessionContext", {}).get("sessionIssuer", {})
    message = {
        "alert_type": "Suspicious AWS API activity",
        "event_name": detail.get("eventName", "unknown"),
        "event_source": detail.get("eventSource", event.get("source")),
        "event_time": detail.get("eventTime", event.get("time")),
        "region": event.get("region"),
        "account": event.get("account"),
        "principal_arn": identity.get("arn"),
        "principal_id": identity.get("principalId"),
        "role_issuer_arn": session.get("arn"),
        "source_ip": detail.get("sourceIPAddress"),
        "user_agent": detail.get("userAgent"),
        "request_parameters": detail.get("requestParameters"),
        "resources": detail.get("resources"),
        "request_id": detail.get("requestID"),
        "event_id": detail.get("eventID"),
        "raw_event": event,
    }
    sns.publish(
        TopicArn=TOPIC_ARN,
        Subject=f"AWS Security Alert: {message['event_name']}"[:100],
        Message=json.dumps(message, default=str, indent=2),
    )
    return {"status": "alert-published", "event_name": message["event_name"]}
