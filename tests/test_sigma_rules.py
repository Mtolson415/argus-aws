import uuid
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
SIGMA_DIR = ROOT / "detections" / "sigma"

EXPECTED_EVENT_NAMES = {
    "CreateAccessKey",
    "StopLogging",
    "AttachUserPolicy",
    "StartSession",
    "DeletePublicAccessBlock",
    "ConsoleLogin",
    "6416",
}


def _rules():
    return [
        (path.name, yaml.safe_load(path.read_text(encoding="utf-8")))
        for path in sorted(SIGMA_DIR.glob("*.yml"))
    ]


def test_expected_number_of_sigma_rules():
    assert len(_rules()) == 7


def test_sigma_rules_have_required_structure():
    for name, rule in _rules():
        for key in ("title", "id", "status", "description", "logsource", "detection", "level"):
            assert key in rule, f"{name} missing {key}"
        uuid.UUID(str(rule["id"]))  # validates UUID format
        detection = rule["detection"]
        assert "condition" in detection, name
        assert detection["condition"], name
        assert "product" in rule["logsource"], name


def test_sigma_rule_ids_and_titles_are_unique():
    rules = [rule for _, rule in _rules()]
    assert len({str(r["id"]) for r in rules}) == len(rules)
    assert len({r["title"] for r in rules}) == len(rules)


def test_expected_event_names_are_covered():
    covered: set[str] = set()
    for _, rule in _rules():
        detection = rule["detection"]
        for key, value in detection.items():
            if key == "condition":
                continue
            if isinstance(value, dict):
                event_names = value.get("eventName") or value.get("EventID")
                if isinstance(event_names, list):
                    covered.update(str(v) for v in event_names)
                elif event_names is not None:
                    covered.add(str(event_names))
    assert EXPECTED_EVENT_NAMES.issubset(covered), EXPECTED_EVENT_NAMES - covered
