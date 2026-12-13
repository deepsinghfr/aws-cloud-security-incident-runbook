import os
from unittest.mock import patch

os.environ.setdefault("AWS_DEFAULT_REGION", "us-east-1")
os.environ.setdefault("AWS_ACCESS_KEY_ID", "testing")
os.environ.setdefault("AWS_SECRET_ACCESS_KEY", "testing")
os.environ.setdefault("ALERT_TOPIC_ARN", "arn:aws:sns:us-east-1:111111111111:test")
import src.remediate_s3 as handler


@patch.object(handler.s3, "delete_bucket_policy")
@patch.object(handler.s3, "put_public_access_block")
@patch.object(handler.sns, "publish")
def test_enables_all_public_access_blocks(mock_publish, mock_block, mock_delete):
    event = {"detail": {"eventName": "PutBucketPolicy", "requestParameters": {"bucketName": "lab-bucket"}}}
    result = handler.lambda_handler(event, None)
    assert result["status"] == "remediated"
    assert result["bucket"] == "lab-bucket"
    assert mock_block.call_args.kwargs["PublicAccessBlockConfiguration"]["BlockPublicPolicy"] is True
    mock_delete.assert_called_once_with(Bucket="lab-bucket")
