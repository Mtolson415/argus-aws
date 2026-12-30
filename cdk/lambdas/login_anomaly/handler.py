"""Console login anomaly detector: free-tier impossible-travel proxy.

Compares each successful console login source IP with the last source IP seen for
that username. A change within WINDOW_SECONDS yields a finding. This is a simplified
stand-in for GuardDuty's impossible-travel finding, built to show detection logic
that does not depend on a paid threat-intelligence feed.
"""
from __future__ import annotations

import json
import os
import uuid
from datetime import datetime, timezone


def parse_event_time(value: str | None) -> float:
    """Parse a CloudTrail ISO-8601 timestamp (e.g. 2026-12-30T12:00:00Z) to epoch."""
    if not value:
        return datetime.now(timezone.utc).timestamp()
    normalized = value.replace("Z", "+00:00")
    return datetime.fromisoformat(normalized).timestamp()


def classify_login(
    previous: dict | None,
    source_ip: str,
    event_epoch: float,
    window_seconds: int,
) -> dict:
    """Return {"baseline": {...}, "finding": spec | None}.

    previous: the stored baseline item for the username (last_ip, last_seen_epoch).
    """
    baseline = {"last_ip": source_ip, "last_seen_epoch": int(event_epoch)}
    if previous is None:
        return {"baseline": baseline, "finding": None}

    last_ip = previous.get("last_ip")
    try:
        last_seen = int(previous.get("last_seen_epoch", 0))
    except (TypeError, ValueError):
        last_seen = 0

    # Missing/corrupt baseline timestamp: reset the baseline without alerting.
    if last_seen <= 0 or not last_ip or last_ip == source_ip:
        return {"baseline": baseline, "finding": None}

    delta = event_epoch - last_seen
    if 0 <= delta <= window_seconds:
        finding = {
            "detector_id": "OOB-AUTH-002",
            "title": "Console login from a new source IP within a short window (impossible-travel proxy)",
            "severity": "HIGH",
            "description": (
                f"Successful console login from {source_ip} occurred {int(delta)}s after the "
                f"previous login from {last_ip} (window {window_seconds}s)."
            ),
            "mitre": "T1078.004",
            "previous_ip": last_ip,
            "delta_seconds": int(delta),
        }
        return {"baseline": baseline, "finding": finding}

    return {"baseline": baseline, "finding": None}


def handler(event, context):  # noqa: ARG001 - AWS Lambda signature
    detail = event.get("detail") or {}
    outcome = (detail.get("responseElements") or {}).get("ConsoleLogin", "Success")
    if outcome != "Success":
        return {"detected": False, "reason": "non-successful login ignored"}

    identity = detail.get("userIdentity") or {}
    if identity.get("type") == "Root":
        username = "root"
    else:
        username = identity.get("userName") or identity.get("type") or "unknown"

    source_ip = detail.get("sourceIPAddress")
    if not source_ip:
        return {"detected": False, "reason": "no sourceIPAddress"}

    event_epoch = parse_event_time(detail.get("eventTime") or event.get("time"))
    window_seconds = int(os.environ.get("WINDOW_SECONDS", "3600"))

    baseline_table_name = os.environ.get("BASELINE_TABLE")
    if not baseline_table_name:
        return {"detected": False, "reason": "BASELINE_TABLE not configured"}

    import boto3

    region = os.environ.get("AWS_REGION")
    dynamodb = boto3.resource("dynamodb", region_name=region)
    baseline_table = dynamodb.Table(baseline_table_name)

    previous = baseline_table.get_item(Key={"username": username}).get("Item")
    result = classify_login(previous, source_ip, event_epoch, window_seconds)
    baseline = result["baseline"]

    baseline_table.put_item(
        Item={
            "username": username,
            "last_ip": baseline["last_ip"],
            "last_seen_epoch": baseline["last_seen_epoch"],
            "last_event_time": datetime.fromtimestamp(
                event_epoch, tz=timezone.utc
            ).strftime("%Y-%m-%dT%H:%M:%SZ"),
        }
    )

    spec = result["finding"]
    if spec is None:
        return {"detected": False, "username": username}

    now = datetime.now(timezone.utc)
    finding = {
        "finding_id": str(uuid.uuid4()),
        "detected_at": now.strftime("%Y-%m-%dT%H:%M:%S.%fZ"),
        "detector_id": spec["detector_id"],
        "title": spec["title"],
        "severity": spec["severity"],
        "description": spec["description"],
        "mitre": spec["mitre"],
        "event_name": "ConsoleLogin",
        "event_source": "signin.amazonaws.com",
        "account": detail.get("recipientAccountId") or event.get("account") or "",
        "region": event.get("region") or "",
        "event_time": detail.get("eventTime") or event.get("time") or "",
        "principal": username,
        "source_ip": source_ip,
        "user_agent": detail.get("userAgent") or "",
        "event_json": json.dumps(detail, separators=(",", ":"), default=str)[:20000],
        "expires_at": int(now.timestamp()) + 90 * 86400,
    }

    print(
        json.dumps(
            {
                "result": "finding",
                "finding_id": finding["finding_id"],
                "detector_id": finding["detector_id"],
                "username": username,
            }
        )
    )

    findings_table_name = os.environ.get("FINDINGS_TABLE")
    if findings_table_name:
        dynamodb.Table(findings_table_name).put_item(Item=finding)

    topic_arn = os.environ.get("ALERT_TOPIC_ARN")
    if topic_arn:
        message = {k: v for k, v in finding.items() if k != "event_json"}
        boto3.client("sns", region_name=region).publish(
            TopicArn=topic_arn,
            Subject=f"[{finding['severity']}] {finding['detector_id']} Console login from new source IP"[:100],
            Message=json.dumps(message, indent=2),
        )

    return {
        "detected": True,
        "finding_id": finding["finding_id"],
        "detector_id": finding["detector_id"],
    }
