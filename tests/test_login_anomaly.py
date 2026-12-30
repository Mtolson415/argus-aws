from datetime import datetime, timezone

from tests.helpers import load_handler

login = load_handler("login_anomaly")


def test_parse_event_time_zulu():
    epoch = login.parse_event_time("2026-12-30T12:00:00Z")
    assert epoch == datetime(2026, 12, 30, 12, 0, 0, tzinfo=timezone.utc).timestamp()


def test_first_login_creates_baseline_without_finding():
    result = login.classify_login(None, "198.51.100.7", 1000.0, 3600)
    assert result["finding"] is None
    assert result["baseline"] == {"last_ip": "198.51.100.7", "last_seen_epoch": 1000}


def test_same_ip_no_finding():
    previous = {"last_ip": "198.51.100.7", "last_seen_epoch": 1000}
    result = login.classify_login(previous, "198.51.100.7", 2000.0, 3600)
    assert result["finding"] is None
    assert result["baseline"]["last_seen_epoch"] == 2000


def test_new_ip_within_window_is_high_finding():
    previous = {"last_ip": "198.51.100.7", "last_seen_epoch": 1000}
    result = login.classify_login(previous, "203.0.113.9", 1100.0, 3600)
    spec = result["finding"]
    assert spec is not None
    assert spec["detector_id"] == "OOB-AUTH-002"
    assert spec["severity"] == "HIGH"
    assert spec["delta_seconds"] == 100
    assert spec["previous_ip"] == "198.51.100.7"


def test_new_ip_after_window_no_finding():
    previous = {"last_ip": "198.51.100.7", "last_seen_epoch": 1000}
    result = login.classify_login(previous, "203.0.113.9", 1000.0 + 7200, 3600)
    assert result["finding"] is None
    assert result["baseline"]["last_ip"] == "203.0.113.9"


def test_negative_delta_clock_skew_no_finding():
    previous = {"last_ip": "198.51.100.7", "last_seen_epoch": 5000}
    result = login.classify_login(previous, "203.0.113.9", 1000.0, 3600)
    assert result["finding"] is None


def test_corrupt_baseline_is_tolerated():
    previous = {"last_ip": "198.51.100.7", "last_seen_epoch": "not-a-number"}
    result = login.classify_login(previous, "203.0.113.9", 1000.0, 3600)
    assert result["finding"] is None


def test_handler_ignores_failed_login_without_aws():
    event = {
        "detail": {
            "responseElements": {"ConsoleLogin": "Failure"},
            "userIdentity": {"type": "IAMUser", "userName": "alice"},
            "sourceIPAddress": "198.51.100.7",
        }
    }
    result = login.handler(event, None)
    assert result["detected"] is False
