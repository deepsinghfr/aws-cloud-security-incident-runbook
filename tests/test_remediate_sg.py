import os
from unittest.mock import patch

os.environ.setdefault("AWS_DEFAULT_REGION", "us-east-1")
os.environ.setdefault("AWS_ACCESS_KEY_ID", "testing")
os.environ.setdefault("AWS_SECRET_ACCESS_KEY", "testing")
os.environ.setdefault("ALERT_TOPIC_ARN", "arn:aws:sns:us-east-1:111111111111:test")
import src.remediate_sg as handler


@patch.object(handler.ec2, "revoke_security_group_ingress")
@patch.object(handler.ec2, "describe_security_groups")
@patch.object(handler.sns, "publish")
def test_revokes_world_open_ssh(mock_publish, mock_describe, mock_revoke):
    mock_describe.return_value = {"SecurityGroups": [{
        "GroupId": "sg-123",
        "IpPermissions": [{
            "IpProtocol": "tcp", "FromPort": 22, "ToPort": 22,
            "IpRanges": [{"CidrIp": "0.0.0.0/0"}], "Ipv6Ranges": []
        }]
    }]}
    result = handler.lambda_handler({"detail": {"requestParameters": {"groupId": "sg-123"}}}, None)
    assert result["security_group_id"] == "sg-123"
    assert len(result["revoked_rules"]) == 1
    mock_revoke.assert_called_once()
