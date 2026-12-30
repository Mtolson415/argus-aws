import json
from pathlib import Path

from detections.correlation.hid_proxy_correlator import correlate, is_unknown_hid

ROOT = Path(__file__).resolve().parents[1]
SAMPLE = ROOT / "detections" / "correlation" / "sample_events.json"


def _hid(ts="2026-12-30T12:00:00Z", **overrides):
    event = {
        "ts": ts,
        "host": "lab-host",
        "event_type": "usb_device_attached",
        "vendor_id": "1d6b",
        "product_id": "0104",
        "device_class": "HID",
        "device_description": "Unknown composite HID",
        "allowlisted": False,
    }
    event.update(overrides)
    return event


def _egress(ts="2026-12-30T12:00:10Z", **overrides):
    event = {
        "ts": ts,
        "host": "lab-host",
        "event_type": "network_egress",
        "remote_ip": "203.0.113.50",
        "remote_port": 443,
        "process": "kvm-relay",
    }
    event.update(overrides)
    return event


def test_known_vendor_is_not_unknown():
    assert is_unknown_hid(_hid(vendor_id="046d", allowlisted=False)) is False


def test_unknown_vendor_is_unknown():
    assert is_unknown_hid(_hid()) is True


def test_non_hid_device_is_ignored():
    assert is_unknown_hid(_hid(device_class="Storage")) is False
    assert correlate([_hid(device_class="Storage"), _egress()]) == []


def test_allowlisted_override():
    assert is_unknown_hid(_hid(allowlisted=True)) is False


def test_unknown_hid_with_egress_within_window_finds():
    findings = correlate([_hid(), _egress()])
    assert len(findings) == 1
    finding = findings[0]
    assert finding["detector_id"] == "OOB-USB-001"
    assert finding["severity"] == "HIGH"
    assert finding["remote_ip"] == "203.0.113.50"
    assert finding["delta_seconds"] == 10


def test_egress_before_attach_no_finding():
    findings = correlate([_egress(ts="2026-12-30T11:59:50Z"), _hid()])
    assert findings == []


def test_egress_after_window_no_finding():
    findings = correlate([_hid(), _egress(ts="2026-12-30T12:10:00Z")], window_seconds=300)
    assert findings == []


def test_egress_on_other_host_no_finding():
    findings = correlate([_hid(), _egress(host="other-host")])
    assert findings == []


def test_known_vendor_with_egress_no_finding():
    findings = correlate([_hid(vendor_id="046d"), _egress()])
    assert findings == []


def test_sample_events_produce_one_finding():
    events = json.loads(SAMPLE.read_text(encoding="utf-8"))
    findings = correlate(events)
    assert len(findings) == 1
    assert findings[0]["vendor_id"] == "1d6b"
    assert findings[0]["remote_ip"] == "203.0.113.50"


def test_one_finding_per_attachment():
    findings = correlate([_hid(), _egress(), _egress(ts="2026-12-30T12:00:20Z")])
    assert len(findings) == 1
