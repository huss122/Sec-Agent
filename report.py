from datetime import datetime
from pathlib import Path

SEVERITIES = ["critical", "high", "medium", "low"]
FIELDS = {
    "title": "Short name of the finding.",
    "severity": "One of: critical, high, medium, low.",
    "location": "File and line, or package and version, e.g. 'database.py:15' or 'PyYAML 5.3.1'.",
    "evidence": "What you checked with the tools, e.g. 'app.py:25 passes the request body to yaml.full_load'.",
    "reason": "Why this severity, in one or two sentences.",
    "fix": "Concrete remediation.",
}
MAX_FIELD = 600
MAX_FINDINGS = 50

SUBMIT_SCHEMA = {
    "type": "function",
    "function": {
        "name": "submit_report",
        "description": "Submit the final triage report. Call this once, after investigating all findings.",
        "parameters": {
            "type": "object",
            "properties": {
                "findings": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "properties": {
                            k: ({"type": "string", "enum": SEVERITIES, "description": v}
                                if k == "severity" else {"type": "string", "description": v})
                            for k, v in FIELDS.items()
                        },
                        "required": list(FIELDS),
                    },
                },
            },
            "required": ["findings"],
        },
    },
}


def validate(args: dict) -> tuple[list[dict] | None, str | None]:
    findings = args.get("findings")
    if not isinstance(findings, list) or not findings:
        return None, "findings must be a non-empty list"
    if len(findings) > MAX_FINDINGS:
        return None, f"at most {MAX_FINDINGS} findings"

    clean = []
    for i, f in enumerate(findings):
        if not isinstance(f, dict) or set(f) != set(FIELDS):
            return None, f"finding {i} must have exactly these fields: {list(FIELDS)}"
        if not all(isinstance(v, str) and v.strip() for v in f.values()):
            return None, f"finding {i}: all fields must be non-empty strings"
        severity = f["severity"].strip().lower()
        if severity not in SEVERITIES:
            return None, f"finding {i}: severity must be one of {SEVERITIES}"
        clean.append({k: v.strip()[:MAX_FIELD] for k, v in f.items()} | {"severity": severity})

    clean.sort(key=lambda f: SEVERITIES.index(f["severity"]))
    return clean, None


def _cell(text: str) -> str:
    return text.replace("|", "\\|").replace("\n", " ")


def render(findings: list[dict], model: str, target: Path, log: list[str] | None = None) -> str:
    counts = {s: sum(f["severity"] == s for f in findings) for s in SEVERITIES}
    lines = [
        "# Security triage report",
        "",
        f"- **Target:** `{target.name}`",
        f"- **Model:** `{model}`",
        f"- **Generated:** {datetime.now():%Y-%m-%d %H:%M}",
        "",
        "| Severity | Count |",
        "|---|---|",
        *(f"| {s.capitalize()} | {counts[s]} |" for s in SEVERITIES),
        "",
        "| # | Severity | Finding | Location |",
        "|---|---|---|---|",
        *(f"| {i} | {f['severity'].capitalize()} | {_cell(f['title'])} | `{_cell(f['location'])}` |"
          for i, f in enumerate(findings, 1)),
        "",
    ]
    for i, f in enumerate(findings, 1):
        lines += [
            f"## {i}. [{f['severity'].upper()}] {f['title']}",
            "",
            f"**Location:** `{f['location']}`",
            "",
            f"**Evidence:** {f['evidence']}",
            "",
            f"**Why this severity:** {f['reason']}",
            "",
            f"**Fix:** {f['fix']}",
            "",
        ]
    if log is not None:
        lines += [
            "## Investigation log",
            "",
            "Every tool call the agent actually made, recorded by the program (not written by the model).",
            "Use it to check the evidence above.",
            "",
            *(f"{i}. {_cell(entry)}" for i, entry in enumerate(log, 1)),
            "",
        ]
    lines.append("_Generated automatically. Review before acting on it._")
    return "\n".join(lines) + "\n"


def save(markdown: str, out_dir: Path) -> Path:
    out_dir.mkdir(exist_ok=True)
    path = out_dir / "report.md"
    path.write_text(markdown, encoding="utf-8")
    return path
