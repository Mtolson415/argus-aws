"""Unit tests for the Floci CloudTrail -> EventBridge bridge."""
from __future__ import annotations

import importlib.util
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
BRIDGE = ROOT / "bridge" / "cloudtrail_to_eventbridge.py"


def _load():
    spec = importlib.util.spec_from_file_location("cloudtrail_to_eventbridge", BRIDGE)
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


bridge = _load()


def test_eventbridge_source_mapping():
    assert bridge.eventbridge_source("iam.amazonaws.com") == "aws.iam"
    assert bridge.eventbridge_source("s3.amazonaws.com") == "aws.s3"
    assert bridge.eventbridge_source("ssm.amazonaws.com") == "aws.ssm"
    assert bridge.eventbridge_source("cloudtrail.amazonaws.com") == "aws.cloudtrail"
    assert bridge.eventbridge_source("ec2.amazonaws.com") == "aws.ec2"
    assert bridge.eventbridge_source("") == "aws.unknown"


def test_build_entry_wraps_cloudtrail_record():
    record = {
        "eventSource": "iam.amazonaws.com",
        "eventName": "CreateAccessKey",
        "eventTime": "2026-12-30T12:00:00Z",
        "userIdentity": {"type": "IAMUser", "userName": "oob-operator"},
    }
    entry = bridge.build_entry(record)
    assert entry["Source"] == "aws.iam"
    assert entry["DetailType"] == "AWS API Call via CloudTrail"
    assert entry["EventBusName"] == "default"
    assert json.loads(entry["Detail"]) == record


def test_record_from_lookup_item():
    item = {"EventId": "1", "CloudTrailEvent": json.dumps({"eventName": "StopLogging"})}
    assert bridge.record_from_lookup_item(item) == {"eventName": "StopLogging"}
    assert bridge.record_from_lookup_item({"EventId": "2", "CloudTrailEvent": "{not json"}) is None
    assert bridge.record_from_lookup_item({"EventId": "3"}) is None


def test_console_login_entry_iam_user():
    entry = bridge.console_login_entry(username="alice", source_ip="198.51.100.4", event_time="2026-12-30T12:00:00Z")
    assert entry["Source"] == "aws.signin"
    assert entry["DetailType"] == "AWS Console Sign In via CloudTrail"
    detail = json.loads(entry["Detail"])
    assert detail["eventName"] == "ConsoleLogin"
    assert detail["userIdentity"]["type"] == "IAMUser"
    assert detail["userIdentity"]["userName"] == "alice"
    assert detail["sourceIPAddress"] == "198.51.100.4"
    assert detail["responseElements"]["ConsoleLogin"] == "Success"


def test_console_login_entry_root():
    entry = bridge.console_login_entry(root=True, outcome="Failure", event_time="2026-12-30T12:00:00Z")
    detail = json.loads(entry["Detail"])
    assert detail["userIdentity"]["type"] == "Root"
    assert detail["responseElements"]["ConsoleLogin"] == "Failure"


class _FakeCloudTrail:
    def __init__(self, items):
        self._items = items

    def lookup_events(self, **kwargs):
        # Single page; newest first like Floci/AWS.
        return {"Events": list(self._items)}


class _FakeEvents:
    def __init__(self):
        self.calls = []

    def put_events(self, Entries):  # noqa: N803 - boto3 parameter name
        self.calls.append(list(Entries))
        return {"FailedEntryCount": 0, "Entries": [{"EventId": str(i)} for i in range(len(Entries))]}


def _item(event_id, name, ts="2026-12-30T12:00:00Z"):
    record = {
        "eventId": event_id,
        "eventName": name,
        "eventSource": "iam.amazonaws.com",
        "eventTime": ts,
        "userIdentity": {"type": "IAMUser", "userName": "oob-operator"},
    }
    return {"EventId": event_id, "EventName": name, "EventSource": "iam.amazonaws.com", "CloudTrailEvent": json.dumps(record)}


def test_forward_once_dedupes_and_orders_oldest_first():
    ct = _FakeCloudTrail([_item("e3", "UpdateLoginProfile"), _item("e2", "CreateAccessKey"), _item("e1", "CreateUser")])
    ev = _FakeEvents()
    state = {"seen_ids": []}

    result = bridge.forward_once(ct, ev, state)

    assert result == {"items": 3, "forwarded": 3, "pending": 3}
    assert len(ev.calls) == 1
    names = [json.loads(entry["Detail"])["eventName"] for entry in ev.calls[0]]
    assert names == ["CreateUser", "CreateAccessKey", "UpdateLoginProfile"]
    assert state["seen_ids"] == ["e1", "e2", "e3"]

    # Second pass forwards nothing new.
    result2 = bridge.forward_once(ct, ev, state)
    assert result2["forwarded"] == 0
    assert len(ev.calls) == 1


def test_forward_once_dry_run_does_not_call_events():
    ct = _FakeCloudTrail([_item("e1", "CreateUser")])
    ev = _FakeEvents()
    state = {"seen_ids": []}
    result = bridge.forward_once(ct, ev, state, dry_run=True)
    assert result["forwarded"] == 1
    assert ev.calls == []


def test_forward_once_batches_ten():
    items = [_item(f"e{i}", "CreateUser") for i in range(12)]
    ct = _FakeCloudTrail(items)
    ev = _FakeEvents()
    state = {"seen_ids": []}
    result = bridge.forward_once(ct, ev, state)
    assert result["forwarded"] == 12
    assert [len(call) for call in ev.calls] == [10, 2]
