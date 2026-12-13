import json
from pathlib import Path

import pytest

from config import ROOT
import tools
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


def test_unpinned_requirements_without_venv(tmp_path):
    (tmp_path / "requirements.txt").write_text("fastapi\nhttpx==0.27.0\n")
    assert "unpinned" in tools.run_pip_audit(tmp_path)["error"]


def test_finds_site_packages(tmp_path):
    for venv_lib in ("Lib/site-packages", "lib/python3.12/site-packages"):
        (tmp_path / ".venv" / venv_lib).mkdir(parents=True)
    assert tools._site_packages(tmp_path).name == "site-packages"


def test_dependency_directories_are_skipped(tmp_path):
    (tmp_path / "app.py").write_text("import secret_lib\n")
    (tmp_path / ".venv").mkdir()
    (tmp_path / ".venv" / "lib.py").write_text("import secret_lib\n")
    target = tmp_path.resolve()

    result = json.loads(call_tool("search_code", json.dumps({"text": "secret_lib"}), target))
    assert [m["file"] for m in result["matches"]] == ["app.py"]
    result = json.loads(call_tool("read_file", json.dumps({"path": ".venv/lib.py"}), target))
    assert "cannot be read" in result["error"]
