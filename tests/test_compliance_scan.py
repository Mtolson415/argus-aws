from tests.helpers import load_handler

scan = load_handler("compliance_scan")


def _good_snapshot() -> dict:
    return {
        "account": "123456789012",
        "trail_name": "oob-lab-trail",
        "trail_logging": True,
        "log_bucket": "oob-lab-logs-123456789012-us-east-1",
        "log_bucket_public_access_block": True,
        "open_admin_sgs": [],
        "root_mfa_enabled": True,
    }


def test_all_controls_pass():
    assert scan.evaluate(_good_snapshot()) == []


def test_cloudtrail_not_logging():
    snapshot = _good_snapshot()
    snapshot["trail_logging"] = False
    ids = [f["detector_id"] for f in scan.evaluate(snapshot)]
    assert ids == ["OOB-CFG-001"]


def test_bucket_not_blocked():
    snapshot = _good_snapshot()
    snapshot["log_bucket_public_access_block"] = False
    ids = [f["detector_id"] for f in scan.evaluate(snapshot)]
    assert ids == ["OOB-CFG-002"]


def test_open_admin_security_groups():
    snapshot = _good_snapshot()
    snapshot["open_admin_sgs"] = [
        {"group_id": "sg-1", "group_name": "bad", "port": 22, "cidr": "0.0.0.0/0"},
        {"group_id": "sg-2", "group_name": "bad2", "port": 3389, "cidr": "::/0"},
    ]
    findings = scan.evaluate(snapshot)
    assert [f["detector_id"] for f in findings] == ["OOB-CFG-003", "OOB-CFG-003"]


def test_root_mfa_disabled():
    snapshot = _good_snapshot()
    snapshot["root_mfa_enabled"] = False
    ids = [f["detector_id"] for f in scan.evaluate(snapshot)]
    assert ids == ["OOB-CFG-004"]


def test_multiple_failures_reported():
    snapshot = _good_snapshot()
    snapshot["trail_logging"] = False
    snapshot["root_mfa_enabled"] = False
    ids = {f["detector_id"] for f in scan.evaluate(snapshot)}
    assert ids == {"OOB-CFG-001", "OOB-CFG-004"}


def test_port_range_matching():
    assert scan._range_hits_admin_port({"IpProtocol": "-1"}) == (True, "all")
    assert scan._range_hits_admin_port({"IpProtocol": "tcp", "FromPort": 0, "ToPort": 65535}) == (True, 22)
    assert scan._range_hits_admin_port({"IpProtocol": "tcp", "FromPort": 3389, "ToPort": 3389}) == (True, 3389)
    assert scan._range_hits_admin_port({"IpProtocol": "tcp", "FromPort": 443, "ToPort": 443}) == (False, None)
