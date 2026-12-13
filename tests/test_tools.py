import json
from pathlib import Path

import pytest

from config import ROOT
from tools import call_tool, run_bandit

TARGET = (ROOT / "testproject").resolve()


def call(name, args=None):
    raw = None if args is None else json.dumps(args)
    return json.loads(call_tool(name, raw, TARGET))


@pytest.mark.parametrize("name", ["run_shell", "run_bandit", "run_pip_audit"])
def test_unknown_tool_is_rejected(name):
    assert "unknown tool" in call(name, {})["error"]


@pytest.mark.parametrize("path", ["../FACIT.md", "../.env", "/etc/passwd", "C:/Windows/win.ini"])
def test_read_file_stays_inside_project(path):
    assert "error" in call("read_file", {"path": path})


def test_read_file_reads_project_file():
    result = call("read_file", {"path": "database.py"})
    assert "f\"SELECT" in result["content"]


@pytest.mark.parametrize("args", [{}, {"path": "app.py", "extra": "x"}, {"path": 5}])
def test_wrong_arguments_are_rejected(args):
    assert "error" in call("read_file", args)


def test_invalid_json_arguments():
    assert "error" in json.loads(call_tool("read_file", "not json", TARGET))


@pytest.mark.parametrize("vuln_id", ["../../etc", "x", "a b", "PYSEC?q=1"])
def test_lookup_osv_rejects_bad_ids(vuln_id):
    assert call("lookup_osv", {"vuln_id": vuln_id})["error"] == "invalid vulnerability id"


def test_search_code_finds_usage_and_non_usage():
    assert call("search_code", {"text": "import joblib"})["count"] == 0
    hits = call("search_code", {"text": "full_load"})["matches"]
    assert hits == [{"file": "app.py", "line": 25, "code": "order = yaml.full_load(self.rfile.read(length))"}]


def test_bandit_finds_planted_code_issues():
    found = {(f["file"], f["test_id"]) for f in run_bandit(TARGET)["findings"]}
    assert found == {("database.py", "B608"), ("payments.py", "B105")}
