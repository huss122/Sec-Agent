import json
from types import SimpleNamespace

from openai.types.chat import ChatCompletionMessage

from agent import run
from config import ROOT, Settings

FINDING = {
    "title": "t", "severity": "high", "location": "a.py:1",
    "evidence": "e", "reason": "r", "fix": "f",
}


SCAN = {"pip_audit": {"findings": [], "count": 0}, "bandit": {"findings": [{"file": "x.py"}], "count": 1}}


def fake_scan(target):
    return SCAN


def tool_call(call_id, name, args):
    return {"id": call_id, "type": "function", "function": {"name": name, "arguments": json.dumps(args)}}


class FakeModel:
    def __init__(self, replies):
        self.replies = replies
        self.requests = []
        self.chat = SimpleNamespace(completions=SimpleNamespace(create=self.create))

    def create(self, **kwargs):
        self.requests.append(kwargs)
        reply = self.replies[len(self.requests) - 1]
        message = ChatCompletionMessage.model_validate({"role": "assistant", "content": None} | reply)
        return SimpleNamespace(choices=[SimpleNamespace(message=message)])


def settings(max_steps=10):
    return Settings("http://unused", "fake", "fake", (ROOT / "testproject").resolve(), max_steps, 10)


def tool_results(model):
    return [m["content"] for m in model.requests[-1]["messages"] if m["role"] == "tool"]


def test_full_run_with_blocked_tool_and_rejected_report():
    model = FakeModel([
        {"tool_calls": [tool_call("1", "search_code", {"text": "import joblib"})]},
        {"tool_calls": [tool_call("2", "read_file", {"path": "../FACIT.md"})]},
        {"tool_calls": [tool_call("3", "submit_report", {"findings": [FINDING | {"severity": "urgent"}]})]},
        {"tool_calls": [tool_call("4", "submit_report", {"findings": [FINDING]})]},
    ])
    findings = run(settings(), client=model, scan=fake_scan)

    assert [f["severity"] for f in findings] == ["high"]
    results = tool_results(model)
    assert "outside the project" in results[1]
    assert "report rejected" in results[2]


def test_text_answer_gets_one_nudge_then_gives_up():
    model = FakeModel([{"content": "report as text"}, {"content": "still text"}])
    assert run(settings(), client=model, scan=fake_scan) is None
    assert len(model.requests) == 2


def test_stops_at_max_steps():
    model = FakeModel([{"tool_calls": [tool_call(str(i), "search_code", {"text": "x"})]} for i in range(5)])
    assert run(settings(max_steps=3), client=model, scan=fake_scan) is None
    assert len(model.requests) == 3


def test_scanners_always_run_and_reach_the_model():
    scanned = []
    model = FakeModel([{"tool_calls": [tool_call("1", "submit_report", {"findings": [FINDING]})]}])
    run(settings(), client=model, scan=lambda target: scanned.append(target) or SCAN)

    assert len(scanned) == 1
    first_message = model.requests[0]["messages"][1]["content"]
    assert '"bandit"' in first_message and "x.py" in first_message
    offered = {t["function"]["name"] for t in model.requests[0]["tools"]}
    assert "run_bandit" not in offered and "run_pip_audit" not in offered


def test_log_records_actual_tool_calls():
    log = []
    model = FakeModel([
        {"tool_calls": [tool_call("1", "search_code", {"text": "import joblib"})]},
        {"tool_calls": [tool_call("2", "submit_report", {"findings": [FINDING]})]},
    ])
    run(settings(), client=model, scan=fake_scan, log=log)

    assert log[0].startswith("scanners -> ")
    assert log[1] == 'search_code {"text": "import joblib"} -> 0 results'
    assert len(log) == 2
