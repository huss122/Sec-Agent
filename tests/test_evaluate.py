import pytest

import evaluate
from evaluate import render, report_name, score, summary


def finding(location, severity, title="t"):
    return {"title": title, "severity": severity, "location": location,
            "evidence": "e", "reason": "r", "fix": "f"}


PYYAML = finding("PyYAML 5.3.1", "critical")
SQL = finding("database.py:15", "high")
KEY = finding("payments.py:4", "high")
JOBLIB = finding("joblib 1.1.0", "low")
PERFECT = [PYYAML, SQL, KEY, JOBLIB]


def test_perfect_report():
    result = score(PERFECT)
    assert (result["found"], result["severity"], result["order"]) == (4, 4, True)
    assert result["extra"] == result["missed"] == []


def test_matching_ignores_case():
    assert score([f | {"location": f["location"].upper()} for f in PERFECT])["found"] == 4


@pytest.mark.parametrize("location,title", [
    ("app.py:25", "Code execution via PyYAML"),
    ("app.py:25", "Unsafe yaml.full_load call"),
    ("requirements.txt:1", "Vulnerable pyyaml version"),
])
def test_title_is_used_when_location_does_not_match(location, title):
    result = score([finding(location, "critical", title), SQL, KEY, JOBLIB])
    assert result["found"] == 4
    assert result["order"]


def test_location_wins_over_title():
    result = score([finding("database.py:15", "high", "Unlike joblib, this is reachable")])
    assert "SQL injection" not in result["missed"]
    assert "joblib" in result["missed"]


def test_evidence_is_not_used_for_matching():
    result = score([finding("app.py:1", "low") | {"evidence": "database.py:15"}])
    assert result["found"] == 0
    assert len(result["extra"]) == 1


def test_missing_finding():
    result = score([PYYAML, SQL, KEY])
    assert result["found"] == 3
    assert result["missed"] == ["joblib"]
    assert not result["order"]


def test_wrong_severity():
    result = score([PYYAML, SQL, KEY, JOBLIB | {"severity": "medium"}])
    assert (result["found"], result["severity"], result["order"]) == (4, 3, True)
    assert result["wrong_severity"] == ["joblib was medium, expected low"]


def test_wrong_order():
    result = score([PYYAML, KEY, SQL, JOBLIB])
    assert (result["found"], result["severity"], result["order"]) == (4, 4, False)


def test_extra_findings_and_duplicates_do_not_affect_order():
    result = score([PYYAML, finding("app.py:40", "high"), SQL, SQL, KEY, JOBLIB])
    assert result["found"] == 4
    assert len(result["extra"]) == 2
    assert result["order"]


def test_failed_runs_are_counted_and_evaluation_continues(monkeypatch):
    clock = [0.0]
    pauses = []
    # (seconds the run takes, outcome)
    outcomes = iter([(1, RuntimeError("rate limit")), (2, None), (20, PERFECT), (30, PERFECT)])

    def fake_run(settings):
        seconds, outcome = next(outcomes)
        clock[0] += seconds
        if isinstance(outcome, Exception):
            raise outcome
        return outcome

    def fake_sleep(seconds):
        pauses.append(seconds)
        clock[0] += seconds

    monkeypatch.setattr(evaluate, "run", fake_run)
    monkeypatch.setattr(evaluate.time, "sleep", fake_sleep)
    monkeypatch.setattr(evaluate.time, "perf_counter", lambda: clock[0])

    results = evaluate.evaluate(None, runs=4, delay=5)

    assert [r["error"] for r in results] == ["RuntimeError: rate limit", "no report submitted", None, None]
    assert [r["seconds"] for r in results] == [1, 2, 20, 30]
    assert pauses == [5, 5, 5]

    text = render(results, "org/model")
    assert "**Completed runs:** 2/4" in text
    assert "**Correct severity:** 8/16" in text
    assert "**Correct order:** 2/4" in text
    assert "**Average time (completed runs):** 25.0s" in text
    assert "Run 1 failed: RuntimeError: rate limit" in text


def test_average_time_without_completed_runs():
    results = [evaluate.failed("x") | {"seconds": 1.0}]
    assert "n/a" in summary(results)[-1]


def test_report_name_is_a_safe_filename():
    assert report_name("openai/gpt-oss-120b") == "eval-openai-gpt-oss-120b.md"
    assert report_name("qwen3.5:9b") == "eval-qwen3.5-9b.md"
