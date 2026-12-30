#!/usr/bin/env python3
"""CDK app for the OOB detection lab.

Usage:
  pip install -r requirements.txt
  CDK_DEFAULT_REGION=us-east-1 [ALERT_EMAIL=you@example.com] cdk deploy
"""
from __future__ import annotations

import os

import aws_cdk as cdk

from stacks.detection_stack import DetectionStack

app = cdk.App()

env = cdk.Environment(
    account=os.environ.get("CDK_DEFAULT_ACCOUNT"),
    region=os.environ.get("CDK_DEFAULT_REGION") or os.environ.get("AWS_REGION") or "us-east-1",
)

DetectionStack(
    app,
    "OobDetectionStack",
    env=env,
    alert_email=os.environ.get("ALERT_EMAIL") or None,
    description="OOB management lab detection stack: EventBridge rules, Lambda handlers, DynamoDB evidence, SNS alerts",
)

app.synth()
