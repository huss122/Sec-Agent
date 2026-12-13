from report import validate

FINDING = {
    "title": "t", "severity": "high", "location": "a.py:1",
    "evidence": "e", "reason": "r", "fix": "f",
}


def test_valid_report_is_sorted_by_severity():
    findings, error = validate({"findings": [
        FINDING | {"severity": "low"},
        FINDING | {"severity": "Critical"},
        FINDING,
    ]})
    assert error is None
    assert [f["severity"] for f in findings] == ["critical", "high", "low"]


def test_unknown_severity_is_rejected():
    _, error = validate({"findings": [FINDING | {"severity": "urgent"}]})
    assert "severity" in error


def test_missing_field_is_rejected():
    incomplete = {k: v for k, v in FINDING.items() if k != "evidence"}
    _, error = validate({"findings": [incomplete]})
    assert "exactly these fields" in error


def test_empty_report_is_rejected():
    _, error = validate({"findings": []})
    assert error


def test_render_includes_investigation_log():
    from pathlib import Path
    from report import render
    text = render([FINDING], "m", Path("x"), ["search_code {\"text\": \"a|b\"} -> 0 results"])
    assert "## Investigation log" in text
    assert "1. search_code" in text and "a\\|b" in text
