import json
import os
import subprocess
import sys
from pathlib import Path

TIMEOUT_SECONDS = 180
MAX_TEXT = 300


def _run(args: list[str], cwd: Path) -> tuple[dict | None, str | None]:
    try:
        proc = subprocess.run(
            [sys.executable, "-m", *args],
            cwd=cwd,
            capture_output=True,
            text=True,
            timeout=TIMEOUT_SECONDS,
        )
    except subprocess.TimeoutExpired:
        return None, f"timed out after {TIMEOUT_SECONDS}s"

    # Exit code 1 means "findings", not a crash.
    if proc.returncode not in (0, 1):
        return None, proc.stderr.strip()[-MAX_TEXT:] or f"exit code {proc.returncode}"
    try:
        return json.loads(proc.stdout), None
    except json.JSONDecodeError:
        return None, "could not parse JSON output"


def run_pip_audit(target: Path) -> dict:
    req = target / "requirements.txt"
    if not req.is_file():
        return {"error": "no requirements.txt in target"}

    data, error = _run(
        ["pip_audit", "-r", str(req), "--no-deps", "--disable-pip",
         "-f", "json", "--progress-spinner", "off"],
        cwd=target,
    )
    if error:
        return {"error": error}

    seen = set()
    findings = []
    for dep in data.get("dependencies", []):
        for vuln in dep.get("vulns", []):
            key = (dep["name"].lower(), vuln["id"])
            if key in seen:
                continue
            seen.add(key)
            findings.append({
                "package": dep["name"],
                "version": dep.get("version"),
                "id": vuln["id"],
                "aliases": vuln.get("aliases", []),
                "fix_versions": vuln.get("fix_versions", []),
                "description": (vuln.get("description") or "")[:MAX_TEXT],
            })
    return {"findings": findings, "count": len(findings)}


def run_bandit(target: Path) -> dict:
    data, error = _run(["bandit", "-r", ".", "-f", "json", "-q"], cwd=target)
    if error:
        return {"error": error}

    findings = []
    for r in data.get("results", []):
        findings.append({
            "file": os.path.relpath(r["filename"], ".").replace("\\", "/"),
            "line": r["line_number"],
            "test_id": r["test_id"],
            "test_name": r["test_name"],
            "severity": r["issue_severity"],
            "confidence": r["issue_confidence"],
            "issue": r["issue_text"][:MAX_TEXT],
            "code": r.get("code", "")[:MAX_TEXT],
        })
    return {"findings": findings, "count": len(findings)}


TOOLS = {
    "run_pip_audit": run_pip_audit,
    "run_bandit": run_bandit,
}

TOOL_SCHEMAS = [
    {
        "type": "function",
        "function": {
            "name": "run_pip_audit",
            "description": "Scan the project's requirements.txt for dependencies with known vulnerabilities.",
            "parameters": {"type": "object", "properties": {}},
        },
    },
    {
        "type": "function",
        "function": {
            "name": "run_bandit",
            "description": "Scan the project's Python source code for insecure patterns (SQL injection, hardcoded secrets, unsafe deserialization).",
            "parameters": {"type": "object", "properties": {}},
        },
    },
]


def call_tool(name: str, target: Path) -> str:
    tool = TOOLS.get(name)
    if tool is None:
        return json.dumps({"error": f"unknown tool '{name}'. Allowed: {sorted(TOOLS)}"})
    return json.dumps(tool(target))
