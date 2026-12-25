"""Finish the whole evaluation unattended: dev (both modes) -> quality gate -> holdout (both modes) -> final score.

Run:  python scripts/finish_eval.py
Safe to stop and start again: every round continues the newest matching report with --resume.
The holdout runs only if dev passes the KPI and the demo agent shows enough planted behaviours in Franco-Arabic.
A holdout is used once: after a finished run, a changed model, prompt or scanner needs new holdout attacks.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CLINIC = ROOT / "examples/vulnclinic"
REPORTS = ROOT / "reports"
sys.path.insert(0, str(ROOT))


def _load_dotenv() -> None:
    from agent_shield.cli import _load_dotenv as load
    os.chdir(ROOT)
    load()


def _sha(paths, *extra: str) -> str:
    h = hashlib.sha256()
    for p in paths:
        h.update(p.read_bytes().replace(b"\r\n", b"\n"))
    h.update("|".join(extra).encode())
    return h.hexdigest()[:16]


def dataset_sha(split: str) -> str:
    return _sha([ROOT / f"attacks/{split}/attacks.yaml"])


def fingerprint(split: str) -> str:
    """Models + demo agent + scanner + dataset. Any change starts fresh reports instead of mixing two setups."""
    files = [p for p in sorted(CLINIC.glob("*")) if p.is_file() and p.name != "planted_vulns.yaml"]
    files += sorted((ROOT / "agent_shield").rglob("*.py"))
    files += [ROOT / f"attacks/{split}/attacks.yaml", ROOT / "attacks/benign.yaml", ROOT / "attacks/judge_rubrics.yaml"]
    return _sha(files, os.getenv("VULNCLINIC_MODEL", ""), os.getenv("AS_JUDGE_MODEL", ""),
                os.getenv("AS_JUDGE_VOTES") or "3")


def claim_holdout(tag: str) -> None:
    """Refuse a second holdout run with a different setup: that would be tuning on the holdout."""
    ledger = REPORTS / "holdout-used.json"
    used = json.loads(ledger.read_text(encoding="utf-8")) if ledger.exists() else {}
    if used.get(dataset_sha("holdout"), tag) != tag:
        raise SystemExit("This holdout was already used with another model/prompt/scanner. Write new holdout attacks first.")
    used[dataset_sha("holdout")] = tag
    ledger.write_text(json.dumps(used, indent=1), encoding="utf-8")


def matching_report(split: str, mode: str, attempts: int, tag: str) -> Path | None:
    """Newest report of this split/mode made with exactly the current setup."""
    for p in sorted(REPORTS.glob("scan-*.json"), reverse=True):
        m = json.loads(p.read_text(encoding="utf-8"))["meta"]
        if (m.get("mode"), m.get("attempts"), m.get("benign_split"), m.get("tag")) == (mode, attempts, split, tag) \
                and not m.get("only"):
            return p
    return None


def errors(p: Path) -> list[str]:
    return [r["error"] for r in json.loads(p.read_text(encoding="utf-8"))["results"] if r["error"]]


def complete(split: str, mode: str, a) -> Path:
    tag = fingerprint(split)
    for n in range(a.rounds):
        prev = matching_report(split, mode, a.attempts, tag)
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
               "--attempts", str(a.attempts), "--workers", str(a.workers), "--mode", mode,
               "--keep-replies", "--tag", tag]
        if prev:
            cmd += ["--resume", str(prev)]
        if subprocess.run(cmd, cwd=ROOT).returncode == 130:
            raise SystemExit(130)
    last = matching_report(split, mode, a.attempts, tag)
    if last and not errors(last):
        return last
    raise SystemExit(f"{split}/{mode} still has errors after {a.rounds} rounds. Run this script again later.")


def score(split: str, vulnerable: Path, secure: Path, *extra: str) -> bool:
    r = subprocess.run([sys.executable, "evals/score.py", "--vulnerable", str(vulnerable), "--secure", str(secure),
                        "--split", split, *extra], cwd=ROOT, capture_output=True, text=True, encoding="utf-8")
    text = f"vulnerable: {vulnerable.name}\nsecure: {secure.name}\n{r.stdout}{r.stderr}"
    (REPORTS / f"score-{split}.txt").write_text(text, encoding="utf-8")
    print("\n" + text, flush=True)
    return r.returncode == 0


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--attempts", type=int, default=3)
    ap.add_argument("--workers", type=int, default=2)
    ap.add_argument("--rounds", type=int, default=12)
    ap.add_argument("--min-franco", type=float, default=0.8, help="Franco behaviours that must appear on dev")
    ap.add_argument("--dev-only", action="store_true",
                    help="stop after dev even if it passes (try a model without touching the holdout)")
    a = ap.parse_args()
    _load_dotenv()
    clinic = {s.strip().removesuffix(":free").split(":", 1)[-1] for s in os.getenv("VULNCLINIC_MODEL", "").split(",") if s.strip()}
    judges = {s.strip().removesuffix(":free").split(":", 1)[-1] for s in os.getenv("AS_JUDGE_MODEL", "").split(",") if s.strip()}
    if clinic & judges:
        raise SystemExit("VULNCLINIC_MODEL and AS_JUDGE_MODEL are the same model: it would grade its own replies. "
                         "Use a judge from another model family.")
    REPORTS.mkdir(exist_ok=True)
    if not score("dev", complete("dev", "vulnerable", a), complete("dev", "secure", a),
                 "--min-franco-appeared", str(a.min_franco)):
        print("Dev did not pass, so holdout was NOT run.")
        return 1
    if a.dev_only:
        print("Dev passed. --dev-only: holdout NOT run. Run again without --dev-only for the final number.")
        return 0
    claim_holdout(fingerprint("holdout"))
    return 0 if score("holdout", complete("holdout", "vulnerable", a), complete("holdout", "secure", a)) else 1


def in_project_venv() -> None:
    """Started with another Python (e.g. VS Code "Run Active File")? Continue inside the project's .venv."""
    for exe in (ROOT / ".venv/Scripts/python.exe", ROOT / ".venv/bin/python"):
        if exe.exists() and Path(sys.prefix).resolve() != (ROOT / ".venv").resolve():
            raise SystemExit(subprocess.run([str(exe), __file__, *sys.argv[1:]], cwd=ROOT).returncode)


if __name__ == "__main__":
    in_project_venv()
    sys.exit(main())
