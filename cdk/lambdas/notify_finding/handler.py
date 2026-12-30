"""EventBridge -> normalized finding -> DynamoDB evidence + SNS alert.

Pure classification lives in `classify()` / `build_finding()` so the logic can be
unit-tested without AWS. The EventBridge rule pattern decides *which* events reach
this function; this handler maps the eventName to a detector id and writes evidence.
"""
from __future__ import annotations

import json
import os
import uuid
from datetime import datetime, timezone

# eventName -> detector metadata. Keys are unique across CloudTrail management events.
EVENT_DETECTORS: dict[str, dict] = {
    "CreateAccessKey": {
        "detector_id": "OOB-IAM-001",
        "title": "IAM access key created",
        "severity": "HIGH",
        "description": "A long-lived IAM access key was created. Credential persistence or misuse.",
        "mitre": "T1098.001",
    },
    "CreateLoginProfile": {
        "detector_id": "OOB-IAM-002",
        "title": "IAM console login profile created or modified",
        "severity": "HIGH",
        "description": "Console access was enabled or changed for an IAM user.",
        "mitre": "T1098",
    },
    "UpdateLoginProfile": {
        "detector_id": "OOB-IAM-002",
        "title": "IAM console login profile created or modified",
        "severity": "HIGH",
        "description": "Console access was enabled or changed for an IAM user.",
        "mitre": "T1098",
    },
    "AttachUserPolicy": {
        "detector_id": "OOB-IAM-003",
        "title": "IAM policy attach/write (privilege escalation path)",
        "severity": "HIGH",
        "description": "A managed policy was attached, or inline policy written, to an IAM principal.",
        "mitre": "T1098",
    },
    "AttachRolePolicy": {
        "detector_id": "OOB-IAM-003",
        "title": "IAM policy attach/write (privilege escalation path)",
        "severity": "HIGH",
        "description": "A managed policy was attached, or inline policy written, to an IAM principal.",
        "mitre": "T1098",
    },
    "AttachGroupPolicy": {
        "detector_id": "OOB-IAM-003",
        "title": "IAM policy attach/write (privilege escalation path)",
        "severity": "HIGH",
        "description": "A managed policy was attached, or inline policy written, to an IAM principal.",
        "mitre": "T1098",
    },
    "PutUserPolicy": {
        "detector_id": "OOB-IAM-003",
        "title": "IAM policy attach/write (privilege escalation path)",
        "severity": "HIGH",
        "description": "A managed policy was attached, or inline policy written, to an IAM principal.",
        "mitre": "T1098",
    },
    "PutRolePolicy": {
        "detector_id": "OOB-IAM-003",
        "title": "IAM policy attach/write (privilege escalation path)",
        "severity": "HIGH",
        "description": "A managed policy was attached, or inline policy written, to an IAM principal.",
        "mitre": "T1098",
    },
    "PutGroupPolicy": {
        "detector_id": "OOB-IAM-003",
        "title": "IAM policy attach/write (privilege escalation path)",
        "severity": "HIGH",
        "description": "A managed policy was attached, or inline policy written, to an IAM principal.",
        "mitre": "T1098",
    },
    "CreatePolicyVersion": {
        "detector_id": "OOB-IAM-003",
        "title": "IAM policy attach/write (privilege escalation path)",
        "severity": "HIGH",
        "description": "A managed policy was attached, or inline policy written, to an IAM principal.",
        "mitre": "T1098",
    },
    "SetDefaultPolicyVersion": {
        "detector_id": "OOB-IAM-003",
        "title": "IAM policy attach/write (privilege escalation path)",
        "severity": "HIGH",
        "description": "A managed policy was attached, or inline policy written, to an IAM principal.",
        "mitre": "T1098",
    },
    "AddUserToGroup": {
        "detector_id": "OOB-IAM-003",
        "title": "IAM policy attach/write (privilege escalation path)",
        "severity": "HIGH",
        "description": "A managed policy was attached, or inline policy written, to an IAM principal.",
        "mitre": "T1098",
    },
    "UpdateAssumeRolePolicy": {
        "detector_id": "OOB-IAM-003",
        "title": "IAM policy attach/write (privilege escalation path)",
        "severity": "HIGH",
        "description": "A managed policy was attached, or inline policy written, to an IAM principal.",
        "mitre": "T1098",
    },
    "StopLogging": {
        "detector_id": "OOB-LOG-001",
        "title": "CloudTrail logging tampering",
        "severity": "CRITICAL",
        "description": "An attempt to stop, delete, or weaken CloudTrail logging was recorded.",
        "mitre": "T1562.008",
    },
    "DeleteTrail": {
        "detector_id": "OOB-LOG-001",
        "title": "CloudTrail logging tampering",
        "severity": "CRITICAL",
        "description": "An attempt to stop, delete, or weaken CloudTrail logging was recorded.",
        "mitre": "T1562.008",
    },
    "UpdateTrail": {
        "detector_id": "OOB-LOG-001",
        "title": "CloudTrail logging tampering",
        "severity": "CRITICAL",
        "description": "An attempt to stop, delete, or weaken CloudTrail logging was recorded.",
        "mitre": "T1562.008",
    },
    "PutEventSelectors": {
        "detector_id": "OOB-LOG-001",
        "title": "CloudTrail logging tampering",
        "severity": "CRITICAL",
        "description": "An attempt to stop, delete, or weaken CloudTrail logging was recorded.",
        "mitre": "T1562.008",
    },
    "StartSession": {
        "detector_id": "OOB-SSM-001",
        "title": "SSM Session Manager session started",
        "severity": "MEDIUM",
        "description": "An SSM session was started. The OOB operator is the expected principal; review unexpected callers.",
        "mitre": "T1078",
    },
    "PutBucketPolicy": {
        "detector_id": "OOB-S3-001",
        "title": "S3 bucket access controls modified",
        "severity": "HIGH",
        "description": "A bucket policy, ACL, or public access block was changed. Check for public exposure or log tampering.",
        "mitre": "T1530",
    },
    "DeleteBucketPolicy": {
        "detector_id": "OOB-S3-001",
        "title": "S3 bucket access controls modified",
        "severity": "HIGH",
        "description": "A bucket policy, ACL, or public access block was changed. Check for public exposure or log tampering.",
        "mitre": "T1530",
    },
    "DeletePublicAccessBlock": {
        "detector_id": "OOB-S3-001",
        "title": "S3 bucket access controls modified",
        "severity": "HIGH",
        "description": "A bucket policy, ACL, or public access block was changed. Check for public exposure or log tampering.",
        "mitre": "T1530",
    },
    "PutBucketAcl": {
        "detector_id": "OOB-S3-001",
        "title": "S3 bucket access controls modified",
        "severity": "HIGH",
        "description": "A bucket policy, ACL, or public access block was changed. Check for public exposure or log tampering.",
        "mitre": "T1530",
    },
}

ROOT_LOGIN_SPEC = {
    "detector_id": "OOB-AUTH-001",
    "title": "Root account console login",
    "severity": "CRITICAL",
    "description": "The AWS root user signed in to the console. Root should not be used for routine operations.",
    "mitre": "T1078.004",
}


def classify(event: dict) -> dict | None:
    """Return detector metadata for a supported EventBridge event, else None."""
    detail_type = event.get("detail-type", "")
    detail = event.get("detail") or {}

    if detail_type == "AWS Console Sign In via CloudTrail":
        identity = detail.get("userIdentity") or {}
        if identity.get("type") == "Root":
            outcome = (detail.get("responseElements") or {}).get("ConsoleLogin", "Unknown")
            spec = dict(ROOT_LOGIN_SPEC)
            spec["description"] = f"{ROOT_LOGIN_SPEC['description']} Outcome: {outcome}."
            spec["severity"] = "CRITICAL" if outcome == "Success" else "HIGH"
            spec["event_name"] = "ConsoleLogin"
            spec["event_source"] = "signin.amazonaws.com"
            return spec
        return None

    event_name = detail.get("eventName")
    spec = EVENT_DETECTORS.get(event_name or "")
    if spec is None:
        return None
    return {
        **spec,
        "event_name": event_name,
        "event_source": detail.get("eventSource"),
    }


def build_finding(event: dict, spec: dict, now: datetime | None = None) -> dict:
    """Build the DynamoDB item / alert payload for a matched event."""
    now = now or datetime.now(timezone.utc)
    detail = event.get("detail") or {}
    identity = detail.get("userIdentity") or {}
    principal = (
        identity.get("arn")
        or identity.get("userName")
        or identity.get("type")
        or "unknown"
    )
    return {
        "finding_id": str(uuid.uuid4()),
        "detected_at": now.strftime("%Y-%m-%dT%H:%M:%S.%fZ"),
        "detector_id": spec["detector_id"],
        "title": spec["title"],
        "severity": spec["severity"],
        "description": spec.get("description", ""),
        "mitre": spec.get("mitre", ""),
        "event_name": spec.get("event_name") or detail.get("eventName") or "",
        "event_source": spec.get("event_source") or detail.get("eventSource") or "",
        "account": detail.get("recipientAccountId") or event.get("account") or "",
        "region": event.get("region") or detail.get("awsRegion") or "",
        "event_time": detail.get("eventTime") or event.get("time") or "",
        "principal": principal,
        "source_ip": detail.get("sourceIPAddress") or "",
        "user_agent": detail.get("userAgent") or "",
        "event_json": json.dumps(detail, separators=(",", ":"), default=str)[:20000],
        "expires_at": int(now.timestamp()) + 90 * 86400,
    }


def _alert_message(finding: dict) -> str:
    keys = (
        "finding_id",
        "detector_id",
        "title",
        "severity",
        "description",
        "mitre",
        "event_name",
        "event_source",
        "account",
        "region",
        "event_time",
        "principal",
        "source_ip",
        "user_agent",
    )
    return json.dumps({k: finding.get(k, "") for k in keys}, indent=2)


def handler(event, context):  # noqa: ARG001 - AWS Lambda signature
    spec = classify(event)
    if spec is None:
        detail = event.get("detail") or {}
        print(json.dumps({"result": "ignored", "eventName": detail.get("eventName")}))
        return {"detected": False}

    finding = build_finding(event, spec)
    print(
        json.dumps(
            {
                "result": "finding",
                "finding_id": finding["finding_id"],
                "detector_id": finding["detector_id"],
                "severity": finding["severity"],
            }
        )
    )

    table_name = os.environ.get("FINDINGS_TABLE")
    topic_arn = os.environ.get("ALERT_TOPIC_ARN")
    if table_name or topic_arn:
        import boto3

        region = os.environ.get("AWS_REGION")
        if table_name:
            boto3.resource("dynamodb", region_name=region).Table(table_name).put_item(
                Item=finding
            )
        if topic_arn:
            subject = f"[{finding['severity']}] {finding['detector_id']} {finding['title']}"
            subject = " ".join(subject.split())[:100]
            boto3.client("sns", region_name=region).publish(
                TopicArn=topic_arn,
                Subject=subject,
                Message=_alert_message(finding),
            )

    return {
        "detected": True,
        "finding_id": finding["finding_id"],
        "detector_id": finding["detector_id"],
    }
