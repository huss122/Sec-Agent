import json
import os
import re
import subprocess  # nosec B404
import sys
import urllib.error
import urllib.request
from pathlib import Path

TIMEOUT_SECONDS = 180
MAX_TEXT = 300
MAX_MATCHES = 40
MAX_FILE_LINES = 300
READABLE_SUFFIXES = {".py", ".txt", ".toml", ".cfg", ".ini", ".json", ".yaml", ".yml"}
VULN_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.:_-]{2,63}$")
OSV_URL = "https://api.osv.dev/v1/vulns/"


def _run(args: list[str], cwd: Path) -> tuple[dict | None, str | None]:
    try:
        # Reviewed: fixed argument list, no shell, no model input.
        proc = subprocess.run(  # nosec B603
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


def _source_files(target: Path):
    for path in sorted(target.rglob("*")):
        if path.is_file() and path.suffix in READABLE_SUFFIXES and not path.is_symlink():
            yield path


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


def search_code(target: Path, text: str) -> dict:
    if not text or len(text) > 100:
        return {"error": "text must be 1-100 characters"}

    needle = text.lower()
    matches = []
    for path in _source_files(target):
        lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
        for number, line in enumerate(lines, 1):
            if needle in line.lower():
                matches.append({
                    "file": path.relative_to(target).as_posix(),
                    "line": number,
                    "code": line.strip()[:MAX_TEXT],
                })
                if len(matches) >= MAX_MATCHES:
                    return {"matches": matches, "count": len(matches), "truncated": True}
    return {"matches": matches, "count": len(matches)}


def read_file(target: Path, path: str) -> dict:
    resolved = (target / path).resolve()
    if not resolved.is_relative_to(target):
        return {"error": "path is outside the project"}
    if not resolved.is_file():
        return {"error": "file not found"}
    if resolved.suffix not in READABLE_SUFFIXES:
        return {"error": f"only these file types can be read: {sorted(READABLE_SUFFIXES)}"}

    lines = resolved.read_text(encoding="utf-8", errors="replace").splitlines()
    numbered = "\n".join(f"{i:4} | {line}" for i, line in enumerate(lines[:MAX_FILE_LINES], 1))
    return {
        "file": resolved.relative_to(target).as_posix(),
        "content": numbered,
        "truncated": len(lines) > MAX_FILE_LINES,
    }


def lookup_osv(target: Path, vuln_id: str) -> dict:
    if not VULN_ID.match(vuln_id or ""):
        return {"error": "invalid vulnerability id"}

    try:
        # Reviewed: fixed https URL, vuln_id is validated by VULN_ID.
        with urllib.request.urlopen(OSV_URL + vuln_id, timeout=20) as resp:  # nosec B310
            data = json.load(resp)
    except urllib.error.HTTPError as e:
        return {"error": f"OSV returned HTTP {e.code}"}
    except (urllib.error.URLError, TimeoutError, json.JSONDecodeError) as e:
        return {"error": f"OSV lookup failed: {e}"}

    affected = []
    for a in data.get("affected", [])[:3]:
        ranges = [ev for r in a.get("ranges", []) for ev in r.get("events", [])]
        affected.append({"package": a.get("package", {}).get("name"), "events": ranges[:6]})

    return {
        "id": data.get("id"),
        "aliases": data.get("aliases", []),
        "summary": (data.get("summary") or "")[:MAX_TEXT],
        "details": (data.get("details") or "")[:1000],
        "severity": data.get("severity", []),
        "affected": affected,
    }


TOOLS = {
    "run_pip_audit": run_pip_audit,
    "run_bandit": run_bandit,
    "search_code": search_code,
    "read_file": read_file,
    "lookup_osv": lookup_osv,
}

TOOL_ARGS = {
    "run_pip_audit": set(),
    "run_bandit": set(),
    "search_code": {"text"},
    "read_file": {"path"},
    "lookup_osv": {"vuln_id"},
}


def _schema(name: str, description: str, args: dict[str, str] | None = None) -> dict:
    args = args or {}
    return {
        "type": "function",
        "function": {
            "name": name,
            "description": description,
            "parameters": {
                "type": "object",
                "properties": {k: {"type": "string", "description": v} for k, v in args.items()},
                "required": list(args),
            },
        },
    }


TOOL_SCHEMAS = [
    _schema("run_pip_audit",
            "Scan the project's requirements.txt for dependencies with known vulnerabilities."),
    _schema("run_bandit",
            "Scan the project's Python source code for insecure patterns (SQL injection, hardcoded secrets, unsafe deserialization)."),
    _schema("search_code",
            "Case-insensitive text search in the project's source files. Use it to check whether a package or function is actually used, e.g. 'import joblib' or 'full_load'.",
            {"text": "Plain text to search for (not a regex), 1-100 characters."}),
    _schema("read_file",
            "Read a source file from the project, with line numbers. Use it to see how a finding is reached, e.g. whether user input flows into it.",
            {"path": "Path relative to the project root, e.g. 'app.py'."}),
    _schema("lookup_osv",
            "Fetch details about a vulnerability from the OSV database: affected versions, severity and description.",
            {"vuln_id": "Vulnerability id, e.g. 'PYSEC-2021-142' or 'CVE-2020-14343'."}),
]


def call_tool(name: str, raw_args: str | None, target: Path) -> str:
    tool = TOOLS.get(name)
    if tool is None:
        return json.dumps({"error": f"unknown tool '{name}'. Allowed: {sorted(TOOLS)}"})

    try:
        args = json.loads(raw_args or "{}") or {}
    except json.JSONDecodeError:
        return json.dumps({"error": "arguments must be valid JSON"})
    if not isinstance(args, dict) or set(args) != TOOL_ARGS[name]:
        return json.dumps({"error": f"{name} takes exactly these arguments: {sorted(TOOL_ARGS[name])}"})
    if not all(isinstance(v, str) for v in args.values()):
        return json.dumps({"error": "all arguments must be strings"})

    return json.dumps(tool(target, **args))
