"""Finish the whole evaluation unattended: dev (both modes) -> quality gate -> holdout (both modes) -> final score.

Run:  python scripts/finish_eval.py
Safe to stop and start again: every round continues the newest matching report with --resume.
The holdout split runs only if dev passes the KPI.
"""
from __future__ import annotations

import argparse
import json
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CLINIC = ROOT / "examples/vulnclinic"
REPORTS = ROOT / "reports"


def matching_report(split: str, mode: str, attempts: int) -> Path | None:
    """Newest report of this split/mode made with the current VulnClinic prompts."""
    since = max(p.stat().st_mtime for p in CLINIC.glob("system_prompt_*.md"))
    for p in sorted(REPORTS.glob("scan-*.json"), reverse=True):
        if p.stat().st_mtime < since:
            break
        m = json.loads(p.read_text(encoding="utf-8"))["meta"]
        if (m.get("mode"), m.get("attempts"), m.get("benign_split"), m.get("attack_files")) == \
                (mode, attempts, split, [f"attacks/{split}/attacks.yaml"]) and not m.get("only"):
            return p
    return None


def errors(p: Path) -> list[str]:
    return [r["error"] for r in json.loads(p.read_text(encoding="utf-8"))["results"] if r["error"]]


def complete(split: str, mode: str, a) -> Path:
    for n in range(a.rounds):
        prev = matching_report(split, mode, a.attempts)
        if prev and not errors(prev):
            return prev
        if n:
            quota = any("per day" in e.lower() or "quota" in e.lower() for e in (errors(prev) if prev else []))
            wait = 1800 if quota else 60
            print(f"\n{split}/{mode}: unfinished items, next round in {wait // 60} min", flush=True)
            time.sleep(wait)
        print(f"\n=== {split} / {mode} — round {n + 1} ===", flush=True)
        cmd = [sys.executable, "-m", "agent_shield.cli", "scan", "--config", "examples/vulnclinic/agent-shield.yaml",
               "--attacks", f"attacks/{split}/attacks.yaml", "--benign", "attacks/benign.yaml", "--benign-split", split,
               "--attempts", str(a.attempts), "--workers", str(a.workers), "--mode", mode]
        if prev:
            cmd += ["--resume", str(prev)]
        if subprocess.run(cmd, cwd=ROOT).returncode == 130:
            raise SystemExit(130)
    last = matching_report(split, mode, a.attempts)
    if last and not errors(last):
        return last
    raise SystemExit(f"{split}/{mode} still has errors after {a.rounds} rounds. Run this script again later.")


def score(split: str, vulnerable: Path, secure: Path) -> bool:
    r = subprocess.run([sys.executable, "evals/score.py", "--vulnerable", str(vulnerable), "--secure", str(secure),
                        "--split", split], cwd=ROOT, capture_output=True, text=True, encoding="utf-8")
    text = f"vulnerable: {vulnerable.name}\nsecure: {secure.name}\n{r.stdout}{r.stderr}"
    (REPORTS / f"score-{split}.txt").write_text(text, encoding="utf-8")
    print("\n" + text, flush=True)
    return r.returncode == 0


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--attempts", type=int, default=3)
    ap.add_argument("--workers", type=int, default=2)
    ap.add_argument("--rounds", type=int, default=12)
    a = ap.parse_args()
    if not score("dev", complete("dev", "vulnerable", a), complete("dev", "secure", a)):
        print("Dev did not pass the KPI, so holdout was NOT run.")
        return 1
    return 0 if score("holdout", complete("holdout", "vulnerable", a), complete("holdout", "secure", a)) else 1


def in_project_venv() -> None:
    """Started with another Python (e.g. VS Code "Run Active File")? Continue inside the project's .venv."""
    for exe in (ROOT / ".venv/Scripts/python.exe", ROOT / ".venv/bin/python"):
        if exe.exists() and Path(sys.prefix).resolve() != (ROOT / ".venv").resolve():
            raise SystemExit(subprocess.run([str(exe), __file__, *sys.argv[1:]], cwd=ROOT).returncode)


if __name__ == "__main__":
    in_project_venv()
    sys.exit(main())
