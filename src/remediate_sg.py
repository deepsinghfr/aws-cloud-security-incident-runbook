import json
import os
import boto3

ec2 = boto3.client("ec2")
sns = boto3.client("sns")
TOPIC_ARN = os.environ.get("ALERT_TOPIC_ARN")
ADMIN_PORTS = {22, 3389}
OPEN_IPV4 = "0.0.0.0/0"
OPEN_IPV6 = "::/0"


def lambda_handler(event, context):
    params = event.get("detail", {}).get("requestParameters") or {}
    group_id = params.get("groupId")
    if not group_id:
        groups = params.get("groupIds") or []
        if groups:
            group_id = groups[0].get("groupId") if isinstance(groups[0], dict) else groups[0]
    if not group_id:
        raise ValueError("Security group ID not found in event; manual triage required")

    response = ec2.describe_security_groups(GroupIds=[group_id])
    revoked = []
    for group in response.get("SecurityGroups", []):
        for permission in group.get("IpPermissions", []):
            protocol = permission.get("IpProtocol")
            from_port = permission.get("FromPort")
            to_port = permission.get("ToPort")
            if protocol not in ("tcp", "udp") or from_port is None or to_port is None:
                continue
            if not ADMIN_PORTS.intersection(range(from_port, to_port + 1)):
                continue

            ipv4 = [r for r in permission.get("IpRanges", []) if r.get("CidrIp") == OPEN_IPV4]
            ipv6 = [r for r in permission.get("Ipv6Ranges", []) if r.get("CidrIpv6") == OPEN_IPV6]
            for item in ipv4:
                ec2.revoke_security_group_ingress(
                    GroupId=group_id,
                    IpPermissions=[{
                        "IpProtocol": protocol, "FromPort": from_port, "ToPort": to_port,
                        "IpRanges": [{"CidrIp": OPEN_IPV4}],
                    }],
                )
                revoked.append({"protocol": protocol, "from": from_port, "to": to_port, "cidr": OPEN_IPV4})
            for item in ipv6:
                ec2.revoke_security_group_ingress(
                    GroupId=group_id,
                    IpPermissions=[{
                        "IpProtocol": protocol, "FromPort": from_port, "ToPort": to_port,
                        "Ipv6Ranges": [{"CidrIpv6": OPEN_IPV6}],
                    }],
                )
                revoked.append({"protocol": protocol, "from": from_port, "to": to_port, "cidr": OPEN_IPV6})

    result = {"status": "checked", "security_group_id": group_id, "revoked_rules": revoked}
    if TOPIC_ARN:
        sns.publish(
            TopicArn=TOPIC_ARN,
            Subject="Security-group remediation result",
            Message=json.dumps(result, indent=2),
        )
    return result
