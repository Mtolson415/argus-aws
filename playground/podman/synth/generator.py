#!/usr/bin/env python3
"""Synthetic data machine for the OOB lab local AWS playground.

Generates synthetic security telemetry and populates the local Floci environment with
realistic data so the GUIs and detection logic have something to work with:

  - DynamoDB: oob-lab-findings (detector items) + oob-lab-login-baseline
  - S3:       oob-lab-synth-data (exports, mock PiKVM audit log, mock screen SVG)
  - Logs:     /aws/oob/lab-host (mock PiKVM audit, HID-proxy telemetry),
              /aws/oob/ssm (session lines), /oob/synth/activity
  - SNS:      oob-lab-synth-alerts (alert messages)
  - SQS:      oob-lab-synth-queue
  - EventBridge default bus: synthetic CloudTrail-shaped events for every detector
  - SSM:      /oob/synth/last-run

Nothing here touches real AWS: all calls go to the endpoint passed on the command line
(default http://127.0.0.1:4566, the Floci emulator) with test credentials.

Pure generator functions (`make_findings`, `make_eventbridge_events`, ...) do not import
boto3 and are unit-tested in playground/podman/tests/test_synth.py.

Usage:
  python3 generator.py --dry-run --count 8
  python3 generator.py --once --count 5
  python3 generator.py --loop --interval 30 --count 3
"""
from __future__ import annotations

import argparse
import json
import os
import random
import sys
import time
import uuid
from datetime import datetime, timedelta, timezone

DEFAULT_ENDPOINT = "http://127.0.0.1:4566"
DEFAULT_REGION = "us-east-1"
DEFAULT_ACCOUNT = "123456789012"

FINDINGS_TABLE = "oob-lab-findings"
BASELINE_TABLE = "oob-lab-login-baseline"
SYNTH_BUCKET = "oob-lab-synth-data"
ALERT_TOPIC = "oob-lab-synth-alerts"
SYNTH_QUEUE = "oob-lab-synth-queue"
HOST_LOG_GROUP = "/aws/oob/lab-host"
SSM_LOG_GROUP = "/aws/oob/ssm"
SYNTH_LOG_GROUP = "/oob/synth/activity"
SSM_LAST_RUN_PARAM = "/oob/synth/last-run"

DOC_IP_PREFIXES = ("198.51.100.", "203.0.113.", "192.0.2.")
USERS = ("alice", "bob", "carol", "dave", "oob-operator")
USER_AGENTS = (
    "aws-cli/2.44.10 Python/3.14.11 Linux/x86_64",
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36",
    "Boto3/1.44.4 md/Botocore#1.44.4",
    "aws-sdk-go-v2/1.40.0",
)
PIKVM_PATHS = ("/api/status", "/api/screen", "/api/power", "/api/hid")

# Detector catalog mirrored from cdk/lambdas and docs/detections.md.
DETECTORS = [
    {
        "detector_id": "OOB-AUTH-001",
        "title": "Root account console login",
        "severity": "CRITICAL",
        "description": "The AWS root user signed in to the console. Root should not be used for routine operations.",
        "mitre": "T1078.004",
        "kind": "console_root",
        "event_name": "ConsoleLogin",
        "event_source": "signin.amazonaws.com",
    },
    {
        "detector_id": "OOB-AUTH-002",
        "title": "Console login from a new source IP within a short window (impossible-travel proxy)",
        "severity": "HIGH",
        "description": "Successful console login from a new source IP within the baseline window.",
        "mitre": "T1078.004",
        "kind": "console_user",
        "event_name": "ConsoleLogin",
        "event_source": "signin.amazonaws.com",
    },
    {
        "detector_id": "OOB-IAM-001",
        "title": "IAM access key created",
        "severity": "HIGH",
        "description": "A long-lived IAM access key was created. Credential persistence or misuse.",
        "mitre": "T1098.001",
        "kind": "api",
        "event_name": "CreateAccessKey",
        "event_source": "iam.amazonaws.com",
    },
    {
        "detector_id": "OOB-IAM-002",
        "title": "IAM console login profile created or modified",
        "severity": "HIGH",
        "description": "Console access was enabled or changed for an IAM user.",
        "mitre": "T1098",
        "kind": "api",
        "event_name": "CreateLoginProfile",
        "event_source": "iam.amazonaws.com",
    },
    {
        "detector_id": "OOB-IAM-003",
        "title": "IAM policy attach/write (privilege escalation path)",
        "severity": "HIGH",
        "description": "A managed policy was attached, or inline policy written, to an IAM principal.",
        "mitre": "T1098",
        "kind": "api",
        "event_name": "AttachUserPolicy",
        "event_source": "iam.amazonaws.com",
    },
    {
        "detector_id": "OOB-LOG-001",
        "title": "CloudTrail logging tampering",
        "severity": "CRITICAL",
        "description": "An attempt to stop, delete, or weaken CloudTrail logging was recorded.",
        "mitre": "T1562.008",
        "kind": "api",
        "event_name": "StopLogging",
        "event_source": "cloudtrail.amazonaws.com",
    },
    {
        "detector_id": "OOB-SSM-001",
        "title": "SSM Session Manager session started",
        "severity": "MEDIUM",
        "description": "An SSM session was started. The OOB operator is the expected principal; review unexpected callers.",
        "mitre": "T1078",
        "kind": "api",
        "event_name": "StartSession",
        "event_source": "ssm.amazonaws.com",
    },
    {
        "detector_id": "OOB-S3-001",
        "title": "S3 bucket access controls modified",
        "severity": "HIGH",
        "description": "A bucket policy, ACL, or public access block was changed. Check for public exposure or log tampering.",
        "mitre": "T1530",
        "kind": "api",
        "event_name": "PutBucketPolicy",
        "event_source": "s3.amazonaws.com",
    },
    {
        "detector_id": "OOB-USB-001",
        "title": "Unrecognized USB HID device attached followed by new outbound connection",
        "severity": "HIGH",
        "description": "Unknown HID device attached; a new outbound connection followed.",
        "mitre": "T1200",
        "kind": "hid",
        "event_name": "usb_device_attached",
        "event_source": "oob-lab.synthetic-endpoint",
    },
    {
        "detector_id": "OOB-CFG-001",
        "title": "CloudTrail trail is not logging",
        "severity": "CRITICAL",
        "description": "CloudTrail trail reports IsLogging != true.",
        "mitre": "",
        "kind": "config",
        "event_name": "ScheduledComplianceScan",
        "event_source": "oob-lab.compliance-scan",
    },
    {
        "detector_id": "OOB-CFG-002",
        "title": "S3 log bucket does not block all public access",
        "severity": "HIGH",
        "description": "The S3 log bucket is missing one or more public access block settings.",
        "mitre": "",
        "kind": "config",
        "event_name": "ScheduledComplianceScan",
        "event_source": "oob-lab.compliance-scan",
    },
    {
        "detector_id": "OOB-CFG-003",
        "title": "Security group exposes an admin port to the internet",
        "severity": "HIGH",
        "description": "A security group allows 0.0.0.0/0 or ::/0 to an admin port.",
        "mitre": "",
        "kind": "config",
        "event_name": "ScheduledComplianceScan",
        "event_source": "oob-lab.compliance-scan",
    },
    {
        "detector_id": "OOB-CFG-004",
        "title": "Root account MFA is not enabled",
        "severity": "HIGH",
        "description": "The AWS account root user does not have an MFA device configured.",
        "mitre": "",
        "kind": "config",
        "event_name": "ScheduledComplianceScan",
        "event_source": "oob-lab.compliance-scan",
    },
]

NOISE_EVENTS = [
    ("DescribeInstances", "ec2.amazonaws.com"),
    ("DescribeSecurityGroups", "ec2.amazonaws.com"),
    ("ListBuckets", "s3.amazonaws.com"),
    ("GetBucketLocation", "s3.amazonaws.com"),
    ("GetParameter", "ssm.amazonaws.com"),
    ("DescribeTrails", "cloudtrail.amazonaws.com"),
    ("ListFunctions", "lambda.amazonaws.com"),
    ("GetCallerIdentity", "sts.amazonaws.com"),
    ("ListUsers", "iam.amazonaws.com"),
]

API_KINDS = {"api"}
CONSOLE_KINDS = {"console_root", "console_user"}


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def make_rng(seed: int, tick: int = 0) -> random.Random:
    return random.Random(f"{seed}:{tick}")


def random_ip(rng: random.Random) -> str:
    return rng.choice(DOC_IP_PREFIXES) + str(rng.randint(2, 254))


def _finding_id(rng: random.Random) -> str:
    return str(uuid.UUID(int=rng.getrandbits(128), version=4))


def _principal(rng: random.Random, account: str, detector: dict) -> tuple[str, str]:
    if detector["kind"] == "console_root":
        return "Root", f"arn:aws:iam::{account}:root"
    user = rng.choice(USERS)
    return user, f"arn:aws:iam::{account}:user/{user}"


def make_finding(
    rng: random.Random,
    detector: dict,
    now: datetime,
    *,
    account: str = DEFAULT_ACCOUNT,
    region: str = DEFAULT_REGION,
) -> dict:
    """Build one DynamoDB findings item matching the deployed detectors' schema."""
    event_time = now - timedelta(seconds=rng.randint(5, 86400))
    user, principal = _principal(rng, account, detector)
    detected_at = iso(now - timedelta(seconds=rng.randint(0, 120)))
    detail = {
        "eventName": detector["event_name"],
        "eventSource": detector["event_source"],
        "eventTime": iso(event_time),
        "sourceIPAddress": random_ip(rng),
        "userAgent": rng.choice(USER_AGENTS),
        "recipientAccountId": account,
        "awsRegion": region,
        "userIdentity": {
            "type": "Root" if detector["kind"] == "console_root" else "IAMUser",
            "arn": principal,
            "userName": user,
            "accountId": account,
        },
    }
    return {
        "finding_id": _finding_id(rng),
        "detected_at": detected_at,
        "detector_id": detector["detector_id"],
        "title": detector["title"],
        "severity": detector["severity"],
        "description": detector["description"],
        "mitre": detector["mitre"],
        "event_name": detector["event_name"],
        "event_source": detector["event_source"],
        "account": account,
        "region": region,
        "event_time": iso(event_time),
        "principal": principal,
        "source_ip": detail["sourceIPAddress"],
        "user_agent": detail["userAgent"],
        "event_json": json.dumps(detail, separators=(",", ":")),
        "expires_at": int(now.timestamp()) + 90 * 86400,
        "synthetic": True,
        "synth_source": "oob-synth",
    }


def make_findings(
    rng: random.Random,
    count: int,
    now: datetime,
    *,
    account: str = DEFAULT_ACCOUNT,
    region: str = DEFAULT_REGION,
) -> list[dict]:
    """Generate `count` findings; every detector appears when count >= len(DETECTORS)."""
    results: list[dict] = []
    if count <= 0:
        return results
    while len(results) < count:
        cycle = DETECTORS[:]
        rng.shuffle(cycle)
        for detector in cycle:
            results.append(make_finding(rng, detector, now, account=account, region=region))
            if len(results) >= count:
                break
    return results


def make_baselines(rng: random.Random, now: datetime, account: str = DEFAULT_ACCOUNT) -> list[dict]:
    """Generate login-baseline rows for the login-anomaly detector."""
    items = []
    for username in ("alice", "bob", "carol", "oob-operator"):
        last_seen = now - timedelta(seconds=rng.randint(600, 7200))
        items.append(
            {
                "username": username,
                "last_ip": random_ip(rng),
                "last_seen_epoch": int(last_seen.timestamp()),
                "last_event_time": iso(last_seen),
                "synthetic": True,
                "synth_source": "oob-synth",
            }
        )
    return items


def _base_record(
    rng: random.Random,
    *,
    event_name: str,
    event_source: str,
    now: datetime,
    account: str,
    region: str,
    user: str,
    principal: str,
    root: bool = False,
    console: bool = False,
) -> dict:
    record = {
        "eventVersion": "1.08",
        "eventID": _finding_id(rng),
        "eventName": event_name,
        "eventSource": event_source,
        "eventTime": iso(now),
        "sourceIPAddress": random_ip(rng),
        "userAgent": rng.choice(USER_AGENTS),
        "recipientAccountId": account,
        "awsRegion": region,
        "userIdentity": {
            "type": "Root" if root else "IAMUser",
            "arn": principal,
            "accountId": account,
        },
    }
    if not root:
        record["userIdentity"]["userName"] = user
    if console:
        record["eventType"] = "AwsConsoleSignIn"
        record["responseElements"] = {"ConsoleLogin": "Success"}
    else:
        record["eventType"] = "AwsApiCall"
        record["requestParameters"] = {"userName": user, "sourceIPAddress": random_ip(rng)}
    return record


def _entry(record: dict, kind: str) -> dict:
    if kind in CONSOLE_KINDS:
        return {
            "Source": "aws.signin",
            "DetailType": "AWS Console Sign In via CloudTrail",
            "Detail": json.dumps(record, separators=(",", ":")),
            "EventBusName": "default",
        }
    source = "aws." + record["eventSource"].split(".")[0]
    return {
        "Source": source,
        "DetailType": "AWS API Call via CloudTrail",
        "Detail": json.dumps(record, separators=(",", ":")),
        "EventBusName": "default",
    }


def make_login_anomaly_pair(
    rng: random.Random,
    now: datetime,
    *,
    account: str = DEFAULT_ACCOUNT,
    region: str = DEFAULT_REGION,
) -> list[dict]:
    """Two console logins for one user from different IPs 90 seconds apart."""
    user = rng.choice(USERS)
    principal = f"arn:aws:iam::{account}:user/{user}"
    first = _base_record(
        rng,
        event_name="ConsoleLogin",
        event_source="signin.amazonaws.com",
        now=now - timedelta(seconds=150),
        account=account,
        region=region,
        user=user,
        principal=principal,
        console=True,
    )
    second = _base_record(
        rng,
        event_name="ConsoleLogin",
        event_source="signin.amazonaws.com",
        now=now - timedelta(seconds=60),
        account=account,
        region=region,
        user=user,
        principal=principal,
        console=True,
    )
    # Guarantee the IPs differ so the login-anomaly detector fires.
    if second["sourceIPAddress"] == first["sourceIPAddress"]:
        second["sourceIPAddress"] = "203.0.113.250"
    return [_entry(first, "console_user"), _entry(second, "console_user")]


def make_eventbridge_events(
    rng: random.Random,
    count: int,
    now: datetime,
    *,
    account: str = DEFAULT_ACCOUNT,
    region: str = DEFAULT_REGION,
) -> list[dict]:
    """Generate CloudTrail-shaped EventBridge entries (detectors + benign noise)."""
    entries: list[dict] = []
    if count <= 0:
        return entries
    signal_detectors = [d for d in DETECTORS if d["kind"] in API_KINDS | CONSOLE_KINDS]
    produced = 0
    while produced < count:
        cycle = signal_detectors[:]
        rng.shuffle(cycle)
        for detector in cycle:
            if produced >= count:
                break
            if detector["kind"] == "console_user":
                entries.extend(make_login_anomaly_pair(rng, now, account=account, region=region))
                produced += 1
                continue
            user = "root" if detector["kind"] == "console_root" else rng.choice(USERS)
            principal = f"arn:aws:iam::{account}:root" if user == "root" else f"arn:aws:iam::{account}:user/{user}"
            record = _base_record(
                rng,
                event_name=detector["event_name"],
                event_source=detector["event_source"],
                now=now - timedelta(seconds=rng.randint(1, 3600)),
                account=account,
                region=region,
                user=user,
                principal=principal,
                root=detector["kind"] == "console_root",
                console=detector["kind"] == "console_root",
            )
            entries.append(_entry(record, detector["kind"]))
            produced += 1
        # Interleave one benign noise event per cycle so event streams are not all alerts.
        name, source = rng.choice(NOISE_EVENTS)
        user = rng.choice(USERS)
        noise = _base_record(
            rng,
            event_name=name,
            event_source=source,
            now=now - timedelta(seconds=rng.randint(1, 3600)),
            account=account,
            region=region,
            user=user,
            principal=f"arn:aws:iam::{account}:user/{user}",
        )
        noise["userIdentity"]["type"] = "AssumedRole" if rng.random() < 0.3 else "IAMUser"
        entries.append(_entry(noise, "api"))
    return entries


def make_pikvm_audit(rng: random.Random, count: int, now: datetime) -> list[dict]:
    """Mock PiKVM audit records, mixing allowed operator requests and rejected CNs."""
    records = []
    for i in range(count):
        ts = now - timedelta(seconds=(count - i) * 7)
        rejected = rng.random() < 0.2
        cn = "alice" if rejected else "operator"
        path = rng.choice(PIKVM_PATHS)
        body = None
        if path == "/api/power":
            body = {"action": rng.choice(["on", "off", "reset"])}
        elif path == "/api/hid":
            body = {"keys": rng.choice([["ctrl", "alt", "del"], ["enter"], ["esc"]])}
        record = {
            "ts": ts.strftime("%Y-%m-%dT%H:%M:%S.%fZ"),
            "event_type": "mock_pikvm_request",
            "client_cn": cn,
            "method": "POST" if path in ("/api/power", "/api/hid") else "GET",
            "path": path,
            "status": 403 if rejected else 200,
            "remote_addr": "127.0.0.1",
        }
        if body is not None:
            record["body"] = body
        records.append(record)
    return records


def make_ssm_session_lines(rng: random.Random, count: int, now: datetime) -> list[dict]:
    """Synthetic Session Manager transcript lines for /aws/oob/ssm."""
    lines = []
    for i in range(count):
        ts = now - timedelta(seconds=(count - i) * 11)
        lines.append(
            {
                "ts": iso(ts),
                "event_type": "ssm_session",
                "session_id": f"oob-{_finding_id(rng)[:8]}",
                "principal": f"arn:aws:iam::{DEFAULT_ACCOUNT}:user/oob-operator",
                "target": "i-synthetic-oob-lab",
                "command": rng.choice(
                    ["systemctl status mock-pikvm", "curl -s https://localhost:8443/api/status", "journalctl -u mock-pikvm -n 20"]
                ),
                "exit_code": 0,
            }
        )
    return lines


def make_hid_events(rng: random.Random, now: datetime) -> list[dict]:
    """Synthetic USB-HID / egress telemetry matching the HID-proxy correlator schema."""
    host = "lab-host"
    return [
        {
            "ts": iso(now - timedelta(seconds=180)),
            "host": host,
            "event_type": "usb_device_attached",
            "vendor_id": "046d",
            "product_id": "c52b",
            "device_class": "HID",
            "device_description": "Logitech USB Receiver",
            "allowlisted": True,
        },
        {
            "ts": iso(now - timedelta(seconds=120)),
            "host": host,
            "event_type": "usb_device_attached",
            "vendor_id": "1d6b",
            "product_id": "0104",
            "device_class": "HID",
            "device_description": "Unknown composite HID (simulated IP-KVM)",
            "allowlisted": False,
        },
        {
            "ts": iso(now - timedelta(seconds=102)),
            "host": host,
            "event_type": "network_egress",
            "remote_ip": "203.0.113.50",
            "remote_port": 443,
            "process": "kvm-relay",
        },
    ]


def make_s3_objects(
    rng: random.Random,
    findings: list[dict],
    entries: list[dict],
    pikvm: list[dict],
    now: datetime,
) -> dict[str, tuple[str, str]]:
    """Return {key: (content_type, body_text)} for the synthetic S3 bucket."""
    day = now.strftime("%Y-%m-%d")
    hid = make_hid_events(rng, now)
    svg = (
        '<svg xmlns="http://www.w3.org/2000/svg" width="640" height="360">'
        '<rect width="100%" height="100%" fill="#0b1220"/>'
        '<text x="50%" y="50%" fill="#38bdf8" font-family="monospace" font-size="28" '
        'text-anchor="middle">OOB LAB SYNTHETIC SCREEN</text></svg>'
    )
    return {
        "README.txt": (
            "text/plain",
            "Synthetic data generated by oob-synth for the local OOB lab playground. "
            "Safe to delete; nothing here is real.\n",
        ),
        f"exports/findings/findings-{day}.jsonl": (
            "application/x-ndjson",
            "".join(json.dumps(f, separators=(",", ":")) + "\n" for f in findings),
        ),
        f"exports/cloudtrail/events-{day}.jsonl": (
            "application/x-ndjson",
            "".join(e["Detail"] + "\n" for e in entries),
        ),
        f"logs/pikvm-audit-{day}.jsonl": (
            "application/x-ndjson",
            "".join(json.dumps(r, separators=(",", ":")) + "\n" for r in pikvm),
        ),
        f"logs/hid-telemetry-{day}.jsonl": (
            "application/x-ndjson",
            "".join(json.dumps(r, separators=(",", ":")) + "\n" for r in hid),
        ),
        f"screenshots/mock-screen-{day}.svg": ("image/svg+xml", svg),
    }


def make_alert_messages(findings: list[dict]) -> list[dict]:
    """SNS-style alert payloads for a subset of findings."""
    alerts = []
    for finding in findings[:3]:
        subject = f"[{finding['severity']}] {finding['detector_id']} {finding['title']}"[:100]
        message = {
            k: finding.get(k, "")
            for k in (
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
        }
        alerts.append({"subject": subject, "message": json.dumps(message, indent=2)})
    return alerts


def make_queue_messages(rng: random.Random, count: int, now: datetime) -> list[dict]:
    messages = []
    for i in range(count):
        messages.append(
            {
                "ts": iso(now - timedelta(seconds=i * 9)),
                "event_type": "synth_probe",
                "detector_id": rng.choice([d["detector_id"] for d in DETECTORS]),
                "severity": rng.choice(["LOW", "MEDIUM", "HIGH"]),
                "synthetic": True,
            }
        )
    return messages


def batched(items: list, size: int):
    """Yield consecutive chunks of at most `size` items."""
    for i in range(0, len(items), size):
        yield items[i:i + size]


class SynthMachine:
    """Writes synthetic data to a Floci (or any AWS-compatible) endpoint via boto3."""

    def __init__(
        self,
        *,
        endpoint: str = DEFAULT_ENDPOINT,
        region: str = DEFAULT_REGION,
        account: str = DEFAULT_ACCOUNT,
        access_key: str | None = None,
        secret_key: str | None = None,
        seed: int = 42,
    ) -> None:
        import boto3  # lazy so pure generators can be imported without boto3

        self.endpoint = endpoint
        self.region = region
        self.account = account
        self.seed = seed
        self.tick = 0
        self.run_id = uuid.uuid4().hex[:8]
        creds = {
            "endpoint_url": endpoint,
            "region_name": region,
            "aws_access_key_id": access_key or account,
            "aws_secret_access_key": secret_key or "test",
        }
        self.s3 = boto3.client("s3", **creds)
        self.ddb = boto3.client("dynamodb", **creds)
        ddb_resource = boto3.resource("dynamodb", **creds)
        self.findings_table = ddb_resource.Table(FINDINGS_TABLE)
        self.baseline_table = ddb_resource.Table(BASELINE_TABLE)
        self.logs = boto3.client("logs", **creds)
        self.sns = boto3.client("sns", **creds)
        self.sqs = boto3.client("sqs", **creds)
        self.events = boto3.client("events", **creds)
        self.ssm = boto3.client("ssm", **creds)
        self._infra_ready = False
        self._topic_arn: str | None = None
        self._queue_url: str | None = None

    # -- infrastructure ------------------------------------------------------------
    @staticmethod
    def _error_code(exc: Exception) -> str:
        return str(getattr(exc, "response", {}).get("Error", {}).get("Code", ""))

    def _ensure_table(self, name: str, key_schema: list[dict], attributes: list[dict]) -> None:
        try:
            self.ddb.describe_table(TableName=name)
            return
        except Exception as exc:  # noqa: BLE001
            if self._error_code(exc) != "ResourceNotFoundException":
                raise
        try:
            self.ddb.create_table(
                TableName=name,
                KeySchema=key_schema,
                AttributeDefinitions=attributes,
                BillingMode="PAY_PER_REQUEST",
            )
        except Exception as exc:  # noqa: BLE001
            if self._error_code(exc) not in ("ResourceInUseException", "TableAlreadyExistsException"):
                raise

    def ensure_infra(self) -> None:
        if self._infra_ready:
            return
        self._ensure_table(
            FINDINGS_TABLE,
            [
                {"AttributeName": "finding_id", "KeyType": "HASH"},
                {"AttributeName": "detected_at", "KeyType": "RANGE"},
            ],
            [
                {"AttributeName": "finding_id", "AttributeType": "S"},
                {"AttributeName": "detected_at", "AttributeType": "S"},
            ],
        )
        self._ensure_table(
            BASELINE_TABLE,
            [{"AttributeName": "username", "KeyType": "HASH"}],
            [{"AttributeName": "username", "AttributeType": "S"}],
        )
        try:
            self.s3.create_bucket(Bucket=SYNTH_BUCKET)
        except Exception as exc:  # noqa: BLE001
            if self._error_code(exc) not in ("BucketAlreadyOwnedByYou", "BucketAlreadyExists"):
                raise
        self._topic_arn = self.sns.create_topic(Name=ALERT_TOPIC)["TopicArn"]
        self._queue_url = self.sqs.create_queue(QueueName=SYNTH_QUEUE)["QueueUrl"]
        self._infra_ready = True

    def _ensure_log(self, group: str, stream: str) -> None:
        try:
            self.logs.create_log_group(logGroupName=group)
        except Exception as exc:  # noqa: BLE001
            if self._error_code(exc) != "ResourceAlreadyExistsException":
                raise
        try:
            self.logs.create_log_stream(logGroupName=group, logStreamName=stream)
        except Exception as exc:  # noqa: BLE001
            if self._error_code(exc) != "ResourceAlreadyExistsException":
                raise

    def _put_logs(self, group: str, stream: str, records: list, now: datetime) -> int:
        if not records:
            return 0
        self._ensure_log(group, stream)
        events = []
        base_ms = int(now.timestamp() * 1000)
        for i, record in enumerate(records):
            message = record if isinstance(record, str) else json.dumps(record, separators=(",", ":"))
            events.append({"timestamp": base_ms - (len(records) - i) * 1000, "message": message})
        self.logs.put_log_events(logGroupName=group, logStreamName=stream, logEvents=events)
        return len(events)

    # -- main tick -----------------------------------------------------------------
    def seed_once(self, count: int = 4, tick: int | None = None, now: datetime | None = None) -> dict:
        self.ensure_infra()
        tick = self.tick if tick is None else tick
        self.tick = tick + 1
        now = now or utcnow()
        # run_id makes finding IDs unique across container restarts while keeping each
        # run reproducible for a fixed seed (seed + run_id + tick).
        rng = random.Random(f"{self.seed}:{self.run_id}:{tick}")

        findings = make_findings(rng, count, now, account=self.account, region=self.region)
        for item in findings:
            self.findings_table.put_item(Item=item)

        baselines = make_baselines(rng, now, self.account)
        for item in baselines:
            self.baseline_table.put_item(Item=item)

        entries = make_eventbridge_events(rng, max(count, 4), now, account=self.account, region=self.region)
        events_ok = 0
        events_failed = 0
        for batch in batched(entries, 10):
            resp = self.events.put_events(Entries=batch)
            failed = int(resp.get("FailedEntryCount", 0))
            events_failed += failed
            events_ok += len(batch) - failed

        pikvm = make_pikvm_audit(rng, max(count, 3) + 2, now)
        ssm_lines = make_ssm_session_lines(rng, max(count, 2), now)
        hid = make_hid_events(rng, now)
        logs_put = 0
        logs_put += self._put_logs(HOST_LOG_GROUP, "synth-pikvm-audit", pikvm, now)
        logs_put += self._put_logs(HOST_LOG_GROUP, "synth-hid-telemetry", hid, now)
        logs_put += self._put_logs(SSM_LOG_GROUP, "synth-session", ssm_lines, now)
        logs_put += self._put_logs(
            SYNTH_LOG_GROUP,
            "activity",
            [
                {
                    "synth": "tick",
                    "tick": tick,
                    "findings": len(findings),
                    "events": len(entries),
                    "detectors": sorted({f["detector_id"] for f in findings}),
                }
            ],
            now,
        )

        objects = make_s3_objects(rng, findings, entries, pikvm, now)
        for key, (content_type, body) in objects.items():
            self.s3.put_object(Bucket=SYNTH_BUCKET, Key=key, Body=body.encode("utf-8"), ContentType=content_type)
        self.s3.put_object(
            Bucket=SYNTH_BUCKET,
            Key="exports/findings/latest.jsonl",
            Body="".join(json.dumps(f, separators=(",", ":")) + "\n" for f in findings).encode("utf-8"),
            ContentType="application/x-ndjson",
        )

        alerts = make_alert_messages(findings)
        for alert in alerts:
            self.sns.publish(TopicArn=self._topic_arn, Subject=alert["subject"], Message=alert["message"])

        queue_messages = make_queue_messages(rng, max(count, 2), now)
        for message in queue_messages:
            self.sqs.send_message(QueueUrl=self._queue_url, MessageBody=json.dumps(message, separators=(",", ":")))

        self.ssm.put_parameter(
            Name=SSM_LAST_RUN_PARAM,
            Type="String",
            Value=iso(now),
            Overwrite=True,
        )

        return {
            "tick": tick,
            "findings": len(findings),
            "detectors": sorted({f["detector_id"] for f in findings}),
            "events_put": events_ok,
            "events_failed": events_failed,
            "logs_put": logs_put,
            "s3_objects": len(objects) + 1,
            "sns_published": len(alerts),
            "sqs_sent": len(queue_messages),
        }


def dry_run_summary(seed: int, count: int, now: datetime | None = None, output_dir: str | None = None) -> dict:
    now = now or utcnow()
    rng = make_rng(seed, 0)
    findings = make_findings(rng, count, now)
    entries = make_eventbridge_events(rng, max(count, 4), now)
    pikvm = make_pikvm_audit(rng, max(count, 3) + 2, now)
    hid = make_hid_events(rng, now)
    objects = make_s3_objects(rng, findings, entries, pikvm, now)
    summary = {
        "dry_run": True,
        "seed": seed,
        "count": count,
        "findings": len(findings),
        "detectors": sorted({f["detector_id"] for f in findings}),
        "eventbridge_entries": len(entries),
        "pikvm_audit_records": len(pikvm),
        "hid_events": len(hid),
        "s3_objects": sorted(objects),
        "sample_finding": findings[0] if findings else None,
        "sample_eventbridge_entry": entries[0] if entries else None,
    }
    if output_dir:
        from pathlib import Path

        out = Path(output_dir)
        out.mkdir(parents=True, exist_ok=True)
        (out / "findings.jsonl").write_text("".join(json.dumps(f) + "\n" for f in findings), encoding="utf-8")
        (out / "eventbridge-events.jsonl").write_text("".join(json.dumps(e) + "\n" for e in entries), encoding="utf-8")
        for key, (_, body) in objects.items():
            target = out / "s3" / key
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(body, encoding="utf-8")
        summary["output_dir"] = str(out)
    return summary


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Synthetic data machine for the local OOB AWS playground.")
    parser.add_argument("--endpoint", default=os.environ.get("AWS_ENDPOINT_URL", DEFAULT_ENDPOINT))
    parser.add_argument("--region", default=os.environ.get("AWS_REGION", DEFAULT_REGION))
    parser.add_argument("--account", default=os.environ.get("OOB_ACCOUNT_ID", DEFAULT_ACCOUNT))
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--count", type=int, default=4, help="findings per tick (also scales the other datasets)")
    parser.add_argument("--once", action="store_true", help="generate one tick and exit (default)")
    parser.add_argument("--loop", action="store_true", help="keep generating every --interval seconds")
    parser.add_argument("--interval", type=int, default=30)
    parser.add_argument("--max-ticks", type=int, default=0, help="with --loop, stop after N ticks (0 = forever)")
    parser.add_argument("--dry-run", action="store_true", help="generate locally, do not call AWS")
    parser.add_argument("--output-dir", help="with --dry-run, write generated JSONL/S3 fixtures to this directory")
    args = parser.parse_args(argv)

    if args.dry_run:
        summary = dry_run_summary(args.seed, args.count, output_dir=args.output_dir)
        print(json.dumps(summary, indent=2))
        return 0

    machine = SynthMachine(
        endpoint=args.endpoint,
        region=args.region,
        account=args.account,
        seed=args.seed,
    )
    if not args.loop:
        try:
            summary = machine.seed_once(count=args.count)
        except Exception as exc:  # noqa: BLE001
            print(json.dumps({"synth": "error", "error": f"{type(exc).__name__}: {exc}"}), file=sys.stderr)
            return 1
        print(json.dumps({"synth": "tick", **summary}))
        return 0

    tick = 0
    while True:
        try:
            summary = machine.seed_once(count=args.count, tick=tick)
            print(json.dumps({"synth": "tick", **summary}), flush=True)
        except Exception as exc:  # noqa: BLE001 - keep the daemon alive while Floci starts
            print(json.dumps({"synth": "error", "error": f"{type(exc).__name__}: {exc}"}), flush=True)
        tick += 1
        if args.max_ticks and tick >= args.max_ticks:
            return 0
        try:
            time.sleep(args.interval)
        except KeyboardInterrupt:
            return 0


if __name__ == "__main__":
    sys.exit(main())
