import json
from datetime import datetime, timezone

import pytest

from tests.helpers import cloudtrail_event, load_handler

notify = load_handler("notify_finding")


def test_classify_iam_access_key_created():
    spec = notify.classify(cloudtrail_event("CreateAccessKey"))
    assert spec is not None
    assert spec["detector_id"] == "OOB-IAM-001"
    assert spec["severity"] == "HIGH"
    assert spec["event_name"] == "CreateAccessKey"


def test_classify_cloudtrail_tampering_is_critical():
    spec = notify.classify(cloudtrail_event("StopLogging", "cloudtrail.amazonaws.com"))
    assert spec["detector_id"] == "OOB-LOG-001"
    assert spec["severity"] == "CRITICAL"


def test_classify_privesc_events_share_detector():
    for name in ("AttachUserPolicy", "PutRolePolicy", "CreatePolicyVersion", "AddUserToGroup"):
        spec = notify.classify(cloudtrail_event(name))
        assert spec["detector_id"] == "OOB-IAM-003", name


def test_classify_ssm_start_session():
    spec = notify.classify(cloudtrail_event("StartSession", "ssm.amazonaws.com"))
    assert spec["detector_id"] == "OOB-SSM-001"
    assert spec["severity"] == "MEDIUM"


def test_classify_s3_controls_modified():
    for name in ("PutBucketPolicy", "DeleteBucketPolicy", "DeletePublicAccessBlock", "PutBucketAcl"):
        spec = notify.classify(cloudtrail_event(name, "s3.amazonaws.com"))
        assert spec["detector_id"] == "OOB-S3-001"


def test_classify_ignores_unmapped_event():
    assert notify.classify(cloudtrail_event("DescribeInstances", "ec2.amazonaws.com")) is None


def _signin_event(identity_type: str, outcome: str = "Success") -> dict:
    return {
        "source": "aws.signin",
        "detail-type": "AWS Console Sign In via CloudTrail",
        "region": "us-east-1",
        "account": "123456789012",
        "time": "2026-12-30T12:00:00Z",
        "detail": {
            "eventName": "ConsoleLogin",
            "eventSource": "signin.amazonaws.com",
            "eventTime": "2026-12-30T12:00:00Z",
            "sourceIPAddress": "203.0.113.9",
            "userAgent": "Mozilla/5.0",
            "recipientAccountId": "123456789012",
            "userIdentity": {"type": identity_type},
            "responseElements": {"ConsoleLogin": outcome},
        },
    }


def test_classify_root_console_login_success_is_critical():
    spec = notify.classify(_signin_event("Root", "Success"))
    assert spec["detector_id"] == "OOB-AUTH-001"
    assert spec["severity"] == "CRITICAL"
    assert "Success" in spec["description"]


def test_classify_root_console_login_failure_is_high():
    spec = notify.classify(_signin_event("Root", "Failure"))
    assert spec["detector_id"] == "OOB-AUTH-001"
    assert spec["severity"] == "HIGH"


def test_classify_non_root_console_login_is_handled_by_login_anomaly_only():
    assert notify.classify(_signin_event("IAMUser", "Success")) is None


def test_build_finding_fields_and_ttl():
    event = cloudtrail_event("CreateAccessKey")
    spec = notify.classify(event)
    now = datetime(2026, 12, 30, 12, 0, 0, tzinfo=timezone.utc)
    finding = notify.build_finding(event, spec, now=now)

    assert finding["detected_at"] == "2026-12-30T12:00:00.000000Z"
    assert finding["detector_id"] == "OOB-IAM-001"
    assert finding["principal"] == "arn:aws:iam::123456789012:user/oob-operator"
    assert finding["source_ip"] == "198.51.100.7"
    assert finding["account"] == "123456789012"
    assert finding["expires_at"] == int(now.timestamp()) + 90 * 86400
    assert json.loads(finding["event_json"])["eventName"] == "CreateAccessKey"


def test_handler_without_aws_returns_detected(monkeypatch):
    monkeypatch.delenv("FINDINGS_TABLE", raising=False)
    monkeypatch.delenv("ALERT_TOPIC_ARN", raising=False)
    result = notify.handler(cloudtrail_event("CreateAccessKey"), None)
    assert result["detected"] is True
    assert result["detector_id"] == "OOB-IAM-001"


def test_handler_ignores_unknown_event(monkeypatch):
    monkeypatch.delenv("FINDINGS_TABLE", raising=False)
    monkeypatch.delenv("ALERT_TOPIC_ARN", raising=False)
    result = notify.handler(cloudtrail_event("DescribeInstances", "ec2.amazonaws.com"), None)
    assert result == {"detected": False}
