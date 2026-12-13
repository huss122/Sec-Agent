import argparse
import re
import sys
import time
from datetime import datetime

from agent import run
from config import ROOT, Settings, load_settings

# Expected findings for testproject, in priority order.
EXPECTED = [
    {"name": "PyYAML", "keywords": ["pyyaml", "full_load"], "severity": "critical"},
    {"name": "SQL injection", "keywords": ["database.py"], "severity": "high"},
    {"name": "Hardcoded API key", "keywords": ["payments.py"], "severity": "high"},
    {"name": "joblib", "keywords": ["joblib"], "severity": "low"},
]
TOTAL = len(EXPECTED)
TARGET = (ROOT / "testproject").resolve()
MAX_ERROR = 200


def match(finding: dict) -> dict | None:
    # The title is only a fallback, e.g. when PyYAML is reported as 'app.py:25'.
    for field in ("location", "title"):
        text = finding[field].lower()
        for expected in EXPECTED:
            if any(keyword in text for keyword in expected["keywords"]):
                return expected
    return None


def score(findings: list[dict]) -> dict:
    found = []
    extra = []
    wrong_severity = []
    for finding in findings:
        expected = match(finding)
        if expected is None or expected["name"] in found:
            extra.append(f"{finding['title']} ({finding['location']})")
            continue
        found.append(expected["name"])
        if finding["severity"] != expected["severity"]:
            wrong_severity.append(f"{expected['name']} was {finding['severity']}, expected {expected['severity']}")

    names = [e["name"] for e in EXPECTED]
    return {
        "found": len(found),
        "missed": [n for n in names if n not in found],
        "extra": extra,
        "severity": len(found) - len(wrong_severity),
        "wrong_severity": wrong_severity,
        "order": found == names,
        "error": None,
    }


def failed(error: str) -> dict:
    return score([]) | {"error": " ".join(error.split())[:MAX_ERROR]}


def evaluate(settings: Settings, runs: int, delay: float) -> list[dict]:
    results = []
    for number in range(1, runs + 1):
        if number > 1:
            print(f"\nWaiting {delay:g}s...", flush=True)
            time.sleep(delay)
        print(f"\n=== Run {number}/{runs} ===", flush=True)

        start = time.perf_counter()
        try:
            findings = run(settings)
            result = score(findings) if findings else failed("no report submitted")
        # One broken run must not stop the evaluation.
        except Exception as e:
            result = failed(f"{type(e).__name__}: {e}")
        result["seconds"] = time.perf_counter() - start

        results.append(result)
        status = f"failed: {result['error']}" if result["error"] else f"found {result['found']}/{TOTAL}"
        print(f"Run {number}: {status} ({result['seconds']:.1f}s)", flush=True)
    return results


def summary(results: list[dict]) -> list[str]:
    runs = len(results)
    cases = runs * TOTAL
    times = [r["seconds"] for r in results if not r["error"]]
    average = f"{sum(times) / len(times):.1f}s" if times else "n/a"
    return [
        f"- **Completed runs:** {len(times)}/{runs}",
        f"- **Found:** {sum(r['found'] for r in results)}/{cases}",
        f"- **Correct severity:** {sum(r['severity'] for r in results)}/{cases}",
        f"- **Correct order:** {sum(r['order'] for r in results)}/{runs}",
        f"- **Extra findings:** {sum(len(r['extra']) for r in results)}",
        f"- **Average time (completed runs):** {average}",
    ]


def render(results: list[dict], model: str) -> str:
    lines = [
        "# Agent evaluation",
        "",
        f"- **Model:** `{model}`",
        f"- **Generated:** {datetime.now():%Y-%m-%d %H:%M}",
        "",
        "## Summary",
        "",
        *summary(results),
        "",
        "Failed runs count as 0 found.",
        "",
        "## Runs",
        "",
        "| Run | Status | Found | Extra | Correct severity | Correct order | Time |",
        "|---|---|---|---|---|---|---|",
    ]
    notes = []
    for i, r in enumerate(results, 1):
        lines.append(
            f"| {i} | {'failed' if r['error'] else 'ok'} | {r['found']}/{TOTAL} | {len(r['extra'])} "
            f"| {r['severity']}/{TOTAL} | {'yes' if r['order'] else 'no'} | {r['seconds']:.1f}s |"
        )
        if r["error"]:
            notes.append(f"- Run {i} failed: {r['error']}")
            continue
        if r["missed"]:
            notes.append(f"- Run {i} missed: {', '.join(r['missed'])}")
        notes += [f"- Run {i} severity: {w}" for w in r["wrong_severity"]]
        notes += [f"- Run {i} extra: {' '.join(e.split())}" for e in r["extra"]]

    if notes:
        lines += ["", "## Notes", "", *notes]
    return "\n".join(lines) + "\n"


def report_name(model: str) -> str:
    return f"eval-{re.sub(r'[^A-Za-z0-9._-]+', '-', model)}.md"


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Measure the agent against the expected findings.")
    parser.add_argument("--runs", type=int, default=3, help="number of runs (default: 3)")
    parser.add_argument("--delay", type=float, default=10, help="seconds between runs (default: 10)")
    args = parser.parse_args()
    if args.runs < 1 or args.delay < 0:
        parser.error("--runs must be at least 1 and --delay cannot be negative")
    return args


def main() -> None:
    args = parse_args()
    # Model output may contain characters the Windows console cannot print.
    sys.stdout.reconfigure(errors="replace")

    settings = load_settings()
    if settings.target_dir != TARGET:
        raise SystemExit("The expected findings only apply to testproject. Set TARGET_DIR=testproject.")

    print(f"Model: {settings.model}  Runs: {args.runs}")
    markdown = render(evaluate(settings, args.runs, args.delay), settings.model)

    out_dir = ROOT / "reports"
    out_dir.mkdir(exist_ok=True)
    path = out_dir / report_name(settings.model)
    path.write_text(markdown, encoding="utf-8")
    print(f"\n{markdown}\nSaved to {path}")


if __name__ == "__main__":
    main()
