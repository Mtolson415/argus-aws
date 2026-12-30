"""Scheduled compliance scan: open-source stand-in for AWS Config/Security Hub.

Free-tier lab controls checked:
  OOB-CFG-001  CloudTrail trail is logging
  OOB-CFG-002  CloudTrail/S3 log bucket blocks all public access
  OOB-CFG-003  No security group exposes SSH/RDP/all-traffic to 0.0.0.0/0 or ::/0
  OOB-CFG-004  Root account MFA is enabled

The pure `evaluate(snapshot)` function is unit-tested; `collect_snapshot()` and
`handler()` do the AWS API calls.
"""
from __future__ import annotations

import json
import os
import uuid
from datetime import datetime, timezone

ADMIN_PORTS = (22, 3389)


def evaluate(snapshot: dict) -> list[dict]:
    """Turn a collected snapshot into zero or more finding specs."""
    findings: list[dict] = []

    def add(detector_id: str, title: str, severity: str, description: str) -> None:
        findings.append(
            {
                "detector_id": detector_id,
                "title": title,
                "severity": severity,
                "description": description,
                "mitre": "",
            }
        )

    if snapshot.get("trail_logging") is not True:
        add(
            "OOB-CFG-001",
            "CloudTrail trail is not logging",
            "CRITICAL",
            f"Trail {snapshot.get('trail_name')!r} reports IsLogging != true.",
        )

    if snapshot.get("log_bucket_public_access_block") is not True:
        add(
            "OOB-CFG-002",
            "S3 log bucket does not block all public access",
            "HIGH",
            f"Bucket {snapshot.get('log_bucket')!r} is missing one or more public access block settings.",
        )

    for sg in snapshot.get("open_admin_sgs", []):
        add(
            "OOB-CFG-003",
            "Security group exposes an admin port to the internet",
            "HIGH",
            (
                f"Security group {sg.get('group_id')} ({sg.get('group_name')}) allows "
                f"{sg.get('cidr')} to port {sg.get('port')}."
            ),
        )

    if snapshot.get("root_mfa_enabled") is False:
        add(
            "OOB-CFG-004",
            "Root account MFA is not enabled",
            "HIGH",
            "The AWS account root user does not have an MFA device configured.",
        )

    return findings


def _range_hits_admin_port(permission: dict) -> tuple[bool, object]:
    """Return (is_open_to_world_on_admin_port, port)."""
    from_port = permission.get("FromPort")
    to_port = permission.get("ToPort")
    protocol = permission.get("IpProtocol")
    if protocol == "-1" or from_port is None or to_port is None:
        return True, "all"
    for port in ADMIN_PORTS:
        if from_port <= port <= to_port:
            return True, port
    return False, None


def collect_snapshot(region: str) -> dict:
    import boto3

    account = boto3.client("sts", region_name=region).get_caller_identity()["Account"]
    trail_name = os.environ["TRAIL_NAME"]
    log_bucket = os.environ["LOG_BUCKET"]

    cloudtrail = boto3.client("cloudtrail", region_name=region)
    trail_logging = bool(cloudtrail.get_trail_status(Name=trail_name).get("IsLogging"))

    s3 = boto3.client("s3", region_name=region)
    try:
        pab = s3.get_public_access_block(Bucket=log_bucket)["PublicAccessBlockConfiguration"]
        bucket_blocked = all(
            bool(pab.get(key))
            for key in (
                "BlockPublicAcls",
                "IgnorePublicAcls",
                "BlockPublicPolicy",
                "RestrictPublicBuckets",
            )
        )
    except Exception:  # noqa: BLE001 - missing config counts as not blocked
        bucket_blocked = False

    ec2 = boto3.client("ec2", region_name=region)
    open_admin_sgs: list[dict] = []
    paginator = ec2.get_paginator("describe_security_groups")
    for page in paginator.paginate():
        for sg in page.get("SecurityGroups", []):
            for permission in sg.get("IpPermissions", []):
                hits, port = _range_hits_admin_port(permission)
                if not hits:
                    continue
                cidrs = [r.get("CidrIp") for r in permission.get("IpRanges", [])]
                cidrs += [r.get("CidrIpv6") for r in permission.get("Ipv6Ranges", [])]
                for cidr in cidrs:
                    if cidr in ("0.0.0.0/0", "::/0"):
                        open_admin_sgs.append(
                            {
                                "group_id": sg.get("GroupId"),
                                "group_name": sg.get("GroupName"),
                                "port": port,
                                "cidr": cidr,
                            }
                        )

    iam = boto3.client("iam", region_name=region)
    summary = iam.get_account_summary().get("SummaryMap", {})
    root_mfa_enabled = bool(summary.get("AccountMFAEnabled", 0))

    return {
        "account": account,
        "trail_name": trail_name,
        "trail_logging": trail_logging,
        "log_bucket": log_bucket,
        "log_bucket_public_access_block": bucket_blocked,
        "open_admin_sgs": open_admin_sgs,
        "root_mfa_enabled": root_mfa_enabled,
    }


def handler(event, context):  # noqa: ARG001 - AWS Lambda signature
    region = os.environ.get("AWS_REGION", "us-east-1")
    snapshot = collect_snapshot(region)
    specs = evaluate(snapshot)
    snapshot["compliance_findings"] = len(specs)

    now = datetime.now(timezone.utc)
    timestamp = now.strftime("%Y-%m-%dT%H:%M:%S.%fZ")
    table_name = os.environ.get("FINDINGS_TABLE")
    topic_arn = os.environ.get("ALERT_TOPIC_ARN")

    if table_name or topic_arn:
        import boto3

        if table_name:
            table = boto3.resource("dynamodb", region_name=region).Table(table_name)
            for spec in specs:
                table.put_item(
                    Item={
                        "finding_id": str(uuid.uuid4()),
                        "detected_at": timestamp,
                        "detector_id": spec["detector_id"],
                        "title": spec["title"],
                        "severity": spec["severity"],
                        "description": spec["description"],
                        "mitre": spec["mitre"],
                        "event_name": "ScheduledComplianceScan",
                        "event_source": "oob-lab.compliance-scan",
                        "account": snapshot["account"],
                        "region": region,
                        "event_time": timestamp,
                        "principal": "compliance-scan-lambda",
                        "source_ip": "",
                        "user_agent": "",
                        "event_json": json.dumps(spec, separators=(",", ":")),
                        "expires_at": int(now.timestamp()) + 90 * 86400,
                    }
                )
        if topic_arn:
            boto3.client("sns", region_name=region).publish(
                TopicArn=topic_arn,
                Subject=(
                    f"[OOB-CFG] compliance scan: {len(specs)} finding(s)"
                    if specs
                    else "[OOB-CFG] compliance scan: all controls passed"
                ),
                Message=json.dumps(
                    {"findings": specs, "snapshot": {k: v for k, v in snapshot.items() if k != "compliance_findings"}},
                    indent=2,
                    default=str,
                ),
            )

    print(json.dumps({"findings": len(specs), "detector_ids": [s["detector_id"] for s in specs]}))
    return {"findings": len(specs)}
