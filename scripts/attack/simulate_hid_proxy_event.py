#!/usr/bin/env python3
"""Simulate the hardware-angle (Phase 4) detection locally.

Feeds the synthetic telemetry in detections/correlation/sample_events.json through
the HID-proxy correlator and prints any findings. This is defensive: it demonstrates
the detection for an unrecognized USB HID / IP-KVM proxy, using only synthetic events.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from detections.correlation.hid_proxy_correlator import correlate  # noqa: E402

SAMPLE = ROOT / "detections" / "correlation" / "sample_events.json"


def main() -> int:
    events = json.loads(SAMPLE.read_text(encoding="utf-8"))
    findings = correlate(events)
    print(json.dumps({"events_ingested": len(events), "findings": findings}, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
