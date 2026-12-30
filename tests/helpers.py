"""Helpers for loading the CDK Lambda handlers in unit tests without AWS."""
from __future__ import annotations

import importlib.util
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def load_handler(name: str):
    path = ROOT / "cdk" / "lambdas" / name / "handler.py"
    spec = importlib.util.spec_from_file_location(f"oob_lambda_{name}", path)
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


def cloudtrail_event(
    event_name: str,
    event_source: str = "iam.amazonaws.com",
    **detail_extra,
) -> dict:
    detail = {
        "eventName": event_name,
        "eventSource": event_source,
        "eventTime": "2026-12-30T12:00:00Z",
        "sourceIPAddress": "198.51.100.7",
        "userAgent": "aws-cli/2.17.0",
        "recipientAccountId": "123456789012",
        "userIdentity": {
            "type": "IAMUser",
            "arn": "arn:aws:iam::123456789012:user/oob-operator",
            "userName": "oob-operator",
        },
        **detail_extra,
    }
    return {
        "source": f"aws.{event_source.split('.')[0]}",
        "detail-type": "AWS API Call via CloudTrail",
        "region": "us-east-1",
        "account": "123456789012",
        "time": "2026-12-30T12:00:00Z",
        "detail": detail,
    }
