"""Unit tests for the synthetic data machine (pure generators + detector compatibility)."""
from __future__ import annotations

import importlib.util
import json
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]  # playground/podman
REPO = Path(__file__).resolve().parents[3]


def _load(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


synth = _load("synth_generator", ROOT / "synth" / "generator.py")
notify = _load("notify_finding_handler", REPO / "cdk" / "lambdas" / "notify_finding" / "handler.py")
login = _load("login_anomaly_handler", REPO / "cdk" / "lambdas" / "login_anomaly" / "handler.py")
hid = _load("hid_proxy_correlator", REPO / "detections" / "correlation" / "hid_proxy_correlator.py")

NOW = datetime(2026, 12, 30, 12, 0, 0, tzinfo=timezone.utc)


def _envelope(entry: dict) -> dict:
    return {
        "source": entry["Source"],
        "detail-type": entry["DetailType"],
        "detail": json.loads(entry["Detail"]),
    }


def test_deterministic_generation():
    a = synth.make_findings(synth.make_rng(42, 0), 6, NOW)
    b = synth.make_findings(synth.make_rng(42, 0), 6, NOW)
    assert a == b
    c = synth.make_findings(synth.make_rng(43, 0), 6, NOW)
    assert [x["finding_id"] for x in a] != [x["finding_id"] for x in c]


def test_findings_cover_every_detector():
    findings = synth.make_findings(synth.make_rng(7, 0), len(synth.DETECTORS), NOW)
    assert len(findings) == len(synth.DETECTORS)
    assert {f["detector_id"] for f in findings} == {d["detector_id"] for d in synth.DETECTORS}


def test_finding_schema_matches_lab():
    findings = synth.make_findings(synth.make_rng(1, 0), 4, NOW)
    required = {
        "finding_id",
        "detected_at",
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
        "event_json",
        "expires_at",
        "synthetic",
    }
    for f in findings:
        assert required.issubset(f.keys())
        assert f["severity"] in {"MEDIUM", "HIGH", "CRITICAL"}
        assert f["synthetic"] is True
        assert f["expires_at"] > int(NOW.timestamp())
        assert isinstance(json.loads(f["event_json"]), dict)
        assert f["detector_id"].startswith("OOB-")


def test_eventbridge_entries_classify_with_real_notify_handler():
    entries = synth.make_eventbridge_events(synth.make_rng(11, 0), 20, NOW)
    assert entries
    seen = {}
    for entry in entries:
        assert entry["DetailType"] in {"AWS API Call via CloudTrail", "AWS Console Sign In via CloudTrail"}
        assert entry["Source"].startswith("aws.")
        envelope = _envelope(entry)
        spec = notify.classify(envelope)
        if spec is not None:
            seen.setdefault(spec["detector_id"], 0)
            seen[spec["detector_id"]] += 1
    # Every API-backed detector must be recognized by the real classification code.
    expected = {d["detector_id"] for d in synth.DETECTORS if d["kind"] in {"api", "console_root"}}
    assert expected.issubset(seen.keys()), expected - set(seen)


def test_console_user_events_not_handled_by_notify_but_feed_login_anomaly():
    pair = synth.make_login_anomaly_pair(synth.make_rng(3, 0), NOW)
    assert len(pair) == 2
    details = [json.loads(e["Detail"]) for e in pair]
    assert details[0]["userIdentity"]["userName"] == details[1]["userIdentity"]["userName"]
    assert details[0]["sourceIPAddress"] != details[1]["sourceIPAddress"]
    assert details[0]["eventTime"] != details[1]["eventTime"]
    # notify_finding should ignore IAM-user console logins (the login anomaly handler owns them)
    assert notify.classify(_envelope(pair[0])) is None
    # The login-anomaly pure logic flags the second login as a rapid IP change.
    first_epoch = login.parse_event_time(details[0]["eventTime"])
    second_epoch = login.parse_event_time(details[1]["eventTime"])
    result = login.classify_login(
        {"last_ip": details[0]["sourceIPAddress"], "last_seen_epoch": int(first_epoch)},
        details[1]["sourceIPAddress"],
        second_epoch,
        3600,
    )
    assert result["finding"] is not None
    assert result["finding"]["detector_id"] == "OOB-AUTH-002"


def test_hid_events_correlate_to_oob_usb_001():
    events = synth.make_hid_events(synth.make_rng(5, 0), NOW)
    findings = hid.correlate(events)
    assert len(findings) == 1
    assert findings[0]["detector_id"] == "OOB-USB-001"
    assert findings[0]["remote_ip"] == "203.0.113.50"


def test_pikvm_audit_schema_and_mix():
    records = synth.make_pikvm_audit(synth.make_rng(9, 0), 25, NOW)
    assert len(records) == 25
    statuses = {r["status"] for r in records}
    assert 200 in statuses
    assert 403 in statuses  # rejected non-allowlisted CN is represented
    for r in records:
        assert r["event_type"] == "mock_pikvm_request"
        assert r["path"].startswith("/api/")
        if r["client_cn"] == "alice":
            assert r["status"] == 403
        else:
            assert r["client_cn"] == "operator"
            assert r["status"] == 200


def test_batched_never_exceeds_put_events_limit():
    items = list(range(23))
    batches = list(synth.batched(items, 10))
    assert [len(b) for b in batches] == [10, 10, 3]
    assert [x for b in batches for x in b] == items


def test_eventbridge_entries_batchable_to_ten():
    entries = synth.make_eventbridge_events(synth.make_rng(13, 0), 15, NOW)
    envelopes = []
    for batch in synth.batched(entries, 10):
        assert len(batch) <= 10
        envelopes.extend(batch)
    assert len(envelopes) == len(entries)


def test_s3_objects_are_parseable_jsonl():
    rng = synth.make_rng(21, 0)
    findings = synth.make_findings(rng, 4, NOW)
    entries = synth.make_eventbridge_events(rng, 4, NOW)
    pikvm = synth.make_pikvm_audit(rng, 4, NOW)
    objects = synth.make_s3_objects(rng, findings, entries, pikvm, NOW)
    assert "README.txt" in objects
    day = NOW.strftime("%Y-%m-%d")
    findings_lines = objects[f"exports/findings/findings-{day}.jsonl"][1].strip().splitlines()
    assert len(findings_lines) == 4
    assert all(json.loads(line)["synthetic"] for line in findings_lines)
    ct_lines = objects[f"exports/cloudtrail/events-{day}.jsonl"][1].strip().splitlines()
    assert len(ct_lines) == len(entries)
    assert all("eventName" in json.loads(line) for line in ct_lines)
    assert objects[f"screenshots/mock-screen-{day}.svg"][0] == "image/svg+xml"


def test_dry_run_summary_and_output_dir(tmp_path):
    summary = synth.dry_run_summary(seed=42, count=5, now=NOW, output_dir=str(tmp_path))
    assert summary["dry_run"] is True
    assert summary["findings"] == 5
    assert summary["eventbridge_entries"] >= 5
    assert (tmp_path / "findings.jsonl").exists()
    assert (tmp_path / "eventbridge-events.jsonl").exists()
    assert (tmp_path / "s3" / "README.txt").exists()
    lines = (tmp_path / "findings.jsonl").read_text().strip().splitlines()
    assert len(lines) == 5
    assert json.loads(lines[0])["detector_id"].startswith("OOB-")


def test_main_dry_run_prints_json(capsys):
    rc = synth.main(["--dry-run", "--count", "3", "--seed", "7"])
    assert rc == 0
    out = json.loads(capsys.readouterr().out)
    assert out["dry_run"] is True
    assert out["count"] == 3
    assert len(out["detectors"]) == 3
