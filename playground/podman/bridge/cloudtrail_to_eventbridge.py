#!/usr/bin/env python3
"""Bridge Floci's CloudTrail event history to the EventBridge default bus.

Floci records IAM/S3/STS/SSM/CloudTrail management events in `LookupEvents` and writes
trail files to S3, but (as of 2.7.0) forwards only Secrets Manager writes to the default
EventBridge bus. This bridge polls the event history and republishes each event as an
"AWS API Call via CloudTrail" event so the CDK detection rules fire locally unchanged.

It can also inject synthetic console sign-in events (`--console-login`, `--root-login`)
for the root-login and login-anomaly detectors, which Floci does not record itself.

Usage:
  source playground/podman/env.sh
  python3 playground/podman/bridge/cloudtrail_to_eventbridge.py --once
  python3 playground/podman/bridge/cloudtrail_to_eventbridge.py --watch --interval 10
  python3 playground/podman/bridge/cloudtrail_to_eventbridge.py --console-login alice --ip 203.0.113.9
  python3 playground/podman/bridge/cloudtrail_to_eventbridge.py --root-login --outcome Success
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

SOURCE_MAP = {
    "iam.amazonaws.com": "aws.iam",
    "s3.amazonaws.com": "aws.s3",
    "ssm.amazonaws.com": "aws.ssm",
    "cloudtrail.amazonaws.com": "aws.cloudtrail",
    "sts.amazonaws.com": "aws.sts",
    "secretsmanager.amazonaws.com": "aws.secretsmanager",
    "signin.amazonaws.com": "aws.signin",
    "lambda.amazonaws.com": "aws.lambda",
    "logs.amazonaws.com": "aws.logs",
    "organizations.amazonaws.com": "aws.organizations",
}

DEFAULT_ENDPOINT = "http://127.0.0.1:4566"
DEFAULT_REGION = "us-east-1"
DEFAULT_ACCOUNT = "123456789012"


def eventbridge_source(event_source: str | None) -> str:
    """Map a CloudTrail eventSource (e.g. iam.amazonaws.com) to an EventBridge source."""
    source = (event_source or "").strip().lower()
    if not source:
        return "aws.unknown"
    if source in SOURCE_MAP:
        return SOURCE_MAP[source]
    if source.endswith(".amazonaws.com"):
        return f"aws.{source.split('.', 1)[0]}"
    return f"aws.{source.split('.', 1)[0]}"


def build_entry(record: dict, bus: str = "default") -> dict:
    """Wrap a CloudTrail record in the EventBridge entry shape our CDK rules expect."""
    return {
        "Source": eventbridge_source(record.get("eventSource")),
        "DetailType": "AWS API Call via CloudTrail",
        "Detail": json.dumps(record, separators=(",", ":"), default=str),
        "EventBusName": bus,
    }


def record_from_lookup_item(item: dict) -> dict | None:
    """Extract the CloudTrail record from a LookupEvents item."""
    raw = item.get("CloudTrailEvent")
    if not raw:
        return None
    if isinstance(raw, dict):
        return raw
    try:
        record = json.loads(raw)
    except (TypeError, json.JSONDecodeError):
        return None
    return record if isinstance(record, dict) else None


def console_login_entry(
    *,
    username: str = "alice",
    outcome: str = "Success",
    root: bool = False,
    source_ip: str = "203.0.113.9",
    user_agent: str = "Mozilla/5.0 (OOB-lab bridge)",
    account: str = DEFAULT_ACCOUNT,
    region: str = DEFAULT_REGION,
    event_time: str | None = None,
    bus: str = "default",
) -> dict:
    """Synthetic 'AWS Console Sign In via CloudTrail' EventBridge entry."""
    event_time = event_time or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    if root:
        identity = {"type": "Root", "accountId": account, "arn": f"arn:aws:iam::{account}:root"}
    else:
        identity = {
            "type": "IAMUser",
            "userName": username,
            "arn": f"arn:aws:iam::{account}:user/{username}",
            "accountId": account,
        }
    record = {
        "eventVersion": "1.08",
        "eventName": "ConsoleLogin",
        "eventSource": "signin.amazonaws.com",
        "eventTime": event_time,
        "sourceIPAddress": source_ip,
        "userAgent": user_agent,
        "recipientAccountId": account,
        "awsRegion": region,
        "userIdentity": identity,
        "responseElements": {"ConsoleLogin": outcome},
    }
    return {
        "Source": "aws.signin",
        "DetailType": "AWS Console Sign In via CloudTrail",
        "Detail": json.dumps(record, separators=(",", ":")),
        "EventBusName": bus,
    }


def load_state(path: Path) -> dict:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        if isinstance(data, dict) and isinstance(data.get("seen_ids"), list):
            return data
    except (OSError, json.JSONDecodeError):
        pass
    return {"seen_ids": []}


def save_state(path: Path, state: dict, keep: int = 5000) -> None:
    state["seen_ids"] = state["seen_ids"][-keep:]
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(json.dumps(state), encoding="utf-8")
    tmp.replace(path)


def fetch_lookup_items(cloudtrail_client, max_pages: int = 20) -> list[dict]:
    """Fetch CloudTrail event history items, newest first, across pages."""
    items: list[dict] = []
    kwargs: dict = {"MaxResults": 50}
    for _ in range(max_pages):
        response = cloudtrail_client.lookup_events(**kwargs)
        items.extend(response.get("Events", []))
        token = response.get("NextToken")
        if not token:
            break
        kwargs = {"MaxResults": 50, "NextToken": token}
    return items


def forward_once(
    cloudtrail_client,
    events_client,
    state: dict,
    *,
    bus: str = "default",
    dry_run: bool = False,
    put_batch_size: int = 10,
) -> dict:
    """Forward unseen lookup events to EventBridge (default bus) and update state."""
    seen = set(state.get("seen_ids", []))
    items = fetch_lookup_items(cloudtrail_client)
    pending: list[tuple[str, dict]] = []
    # LookupEvents returns newest first; forward oldest first.
    for item in reversed(items):
        event_id = item.get("EventId") or (item.get("CloudTrailEvent") or "")[:160]
        if not event_id or event_id in seen:
            continue
        record = record_from_lookup_item(item)
        if record is None:
            continue
        pending.append((event_id, build_entry(record, bus=bus)))

    forwarded = 0
    batches = [pending[i:i + put_batch_size] for i in range(0, len(pending), put_batch_size)]
    for batch in batches:
        if dry_run:
            for event_id, _ in batch:
                seen.add(event_id)
                state["seen_ids"].append(event_id)
            forwarded += len(batch)
            continue
        response = events_client.put_events(Entries=[entry for _, entry in batch])
        failed = response.get("FailedEntryCount", 0)
        if failed:
            failed_entries = response.get("Entries", [])
            print(json.dumps({"bridge": "put_events_partial_failure", "failed": failed, "entries": failed_entries}), file=sys.stderr)
        for event_id, _ in batch:
            seen.add(event_id)
            state["seen_ids"].append(event_id)
        forwarded += len(batch) - failed

    return {"items": len(items), "forwarded": forwarded, "pending": len(pending)}


def make_clients(endpoint: str, region: str, account: str):
    import boto3

    kwargs = {
        "endpoint_url": endpoint,
        "region_name": region,
        "aws_access_key_id": os.environ.get("AWS_ACCESS_KEY_ID", account),
        "aws_secret_access_key": os.environ.get("AWS_SECRET_ACCESS_KEY", "test"),
    }
    return boto3.client("cloudtrail", **kwargs), boto3.client("events", **kwargs)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Bridge Floci CloudTrail history to EventBridge, plus synthetic console-login events.")
    parser.add_argument("--endpoint", default=os.environ.get("AWS_ENDPOINT_URL", DEFAULT_ENDPOINT))
    parser.add_argument("--region", default=os.environ.get("AWS_REGION", DEFAULT_REGION))
    parser.add_argument("--account", default=os.environ.get("OOB_ACCOUNT_ID", DEFAULT_ACCOUNT))
    parser.add_argument("--state-file", default=str(Path(os.environ.get("OOB_DATA_DIR", Path.home() / ".local/share/oob-lab")) / "bridge-state.json"))
    parser.add_argument("--once", action="store_true", help="forward unseen events once and exit (default)")
    parser.add_argument("--watch", action="store_true", help="poll and forward continuously")
    parser.add_argument("--interval", type=int, default=10, help="seconds between polls with --watch")
    parser.add_argument("--dry-run", action="store_true", help="do not call PutEvents; print the count only")
    parser.add_argument("--reset-state", action="store_true", help="forget previously forwarded event ids")
    parser.add_argument("--console-login", metavar="USERNAME", help="emit one synthetic console login for USERNAME")
    parser.add_argument("--root-login", action="store_true", help="with --outcome: emit a synthetic root console login")
    parser.add_argument("--outcome", default="Success", choices=["Success", "Failure"], help="login outcome for synthetic console events")
    parser.add_argument("--ip", default="203.0.113.9", help="source IP for synthetic console events")
    parser.add_argument("--bus", default="default")
    args = parser.parse_args(argv)

    cloudtrail, events = make_clients(args.endpoint, args.region, args.account)

    if args.console_login or args.root_login:
        entry = console_login_entry(
            username=args.console_login or "root",
            outcome=args.outcome,
            root=args.root_login,
            source_ip=args.ip,
            account=args.account,
            region=args.region,
            bus=args.bus,
        )
        if args.dry_run:
            print(json.dumps(entry, indent=2))
            return 0
        response = events.put_events(Entries=[entry])
        print(json.dumps({"synthetic_console_login": True, "root": args.root_login, "user": args.console_login, "failed": response.get("FailedEntryCount", 0)}))
        return 0

    state_path = Path(args.state_file)
    if args.reset_state and state_path.exists():
        state_path.unlink()
    state = load_state(state_path)

    while True:
        try:
            result = forward_once(cloudtrail, events, state, bus=args.bus, dry_run=args.dry_run)
        except Exception as exc:  # noqa: BLE001 - keep --watch alive on transient endpoint errors
            if not args.watch:
                raise
            print(json.dumps({"bridge": "error", "error": str(exc)[:200]}), file=sys.stderr)
            result = {"forwarded": 0, "error": str(exc)[:200]}
        save_state(state_path, state)
        print(json.dumps({"bridge": "flush", **result}))
        if not args.watch:
            return 0
        try:
            time.sleep(args.interval)
        except KeyboardInterrupt:
            return 0


if __name__ == "__main__":
    sys.exit(main())
