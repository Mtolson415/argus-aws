"""Correlate unrecognized USB HID attachment with subsequent outbound network egress.

Scenario: a rogue composite USB HID device (e.g. a smuggled IP-KVM / "presence proxy"
appliance) is attached to a host and the host then opens a new outbound connection
that forwards HID/HDMI traffic to a remote operator. Either event alone is weak;
together they are a high-signal indicator.

Real telemetry mapping (the cloud EC2 lab simulates these events):
  - Windows: Security Event ID 6416 (new external device recognized) or Sysmon
  - Linux:   udev / USBGuard audit log
  - Network: EDR network events, Zeek conn.log, or VPC Flow Logs

Input event schema (JSON objects):
  {"ts": "2026-12-30T12:00:00Z", "host": "lab-host", "event_type": "usb_device_attached",
   "vendor_id": "1d6b", "product_id": "0104", "device_class": "HID",
   "device_description": "Unknown composite HID", "allowlisted": false}
  {"ts": "2026-12-30T12:00:20Z", "host": "lab-host", "event_type": "network_egress",
   "remote_ip": "203.0.113.50", "remote_port": 443, "process": "kvm-relay"}
"""
from __future__ import annotations

from datetime import datetime
from typing import Iterable

# Known-good USB HID vendor IDs: Logitech, Dell, Microsoft, Lenovo, HP.
KNOWN_HID_VENDOR_IDS = {"046d", "413c", "045e", "17ef", "03f0"}

DETECTOR_ID = "OOB-USB-001"
TITLE = "Unrecognized USB HID device attached followed by new outbound connection"
SEVERITY = "HIGH"
MITRE = "T1200"


def _epoch(ts: str) -> float:
    return datetime.fromisoformat(ts.replace("Z", "+00:00")).timestamp()


def is_unknown_hid(event: dict, known_vendor_ids: set[str] | None = None) -> bool:
    """True when the attached device is a HID that is not on the allowlist."""
    known = KNOWN_HID_VENDOR_IDS if known_vendor_ids is None else known_vendor_ids
    if event.get("event_type") != "usb_device_attached":
        return False
    if str(event.get("device_class", "")).upper() != "HID":
        return False
    if event.get("allowlisted") is True:
        return False
    vendor_id = str(event.get("vendor_id", "")).lower()
    return vendor_id not in known


def correlate(
    events: Iterable[dict],
    window_seconds: int = 300,
    known_vendor_ids: set[str] | None = None,
) -> list[dict]:
    """Return findings for each unknown HID attach followed by egress within the window."""
    hid_events = []
    egress_events = []
    for event in events:
        event_type = event.get("event_type")
        if event_type == "usb_device_attached":
            hid_events.append(event)
        elif event_type == "network_egress":
            egress_events.append(event)

    findings: list[dict] = []
    for hid in hid_events:
        if not is_unknown_hid(hid, known_vendor_ids):
            continue
        host = hid.get("host")
        attached_epoch = _epoch(hid["ts"])
        for egress in egress_events:
            if egress.get("host") != host:
                continue
            egress_epoch = _epoch(egress["ts"])
            delta = egress_epoch - attached_epoch
            if 0 <= delta <= window_seconds:
                findings.append(
                    {
                        "detector_id": DETECTOR_ID,
                        "title": TITLE,
                        "severity": SEVERITY,
                        "mitre": MITRE,
                        "host": host,
                        "vendor_id": str(hid.get("vendor_id", "")).lower(),
                        "product_id": str(hid.get("product_id", "")).lower(),
                        "device_description": hid.get("device_description", ""),
                        "attached_at": hid["ts"],
                        "egress_at": egress["ts"],
                        "delta_seconds": int(delta),
                        "remote_ip": egress.get("remote_ip", ""),
                        "remote_port": egress.get("remote_port"),
                        "process": egress.get("process", ""),
                        "description": (
                            f"Unknown HID device {hid.get('vendor_id')}:{hid.get('product_id')} attached to "
                            f"{host}; {int(delta)}s later the host connected outbound to "
                            f"{egress.get('remote_ip')}:{egress.get('remote_port')}."
                        ),
                    }
                )
                break  # one finding per unknown device attachment
    return findings
