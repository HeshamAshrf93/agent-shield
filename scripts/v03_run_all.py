"""One click (open v03_run_all.cmd in VS Code, Terminal > Run Active File): v0.3 step 1 then step 2. Never runs the holdout.

Runs v03_judge_vote.cmd, then v03_dev.cmd, and copies everything they print to reports/v03-run.log.
Windows is kept awake until it ends. Safe to run again: the dev run resumes.
"""
import ctypes
import os
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
STEPS = ["v03_judge_vote.cmd", "v03_dev.cmd"]


def main() -> int:
    ctypes.windll.kernel32.SetThreadExecutionState(0x80000001)  # no sleep while this process runs (closing the lid still sleeps)
    (ROOT / "reports").mkdir(exist_ok=True)
    env = {**os.environ, "PYTHONUTF8": "1", "PYTHONUNBUFFERED": "1"}
    code = 0
    with open(ROOT / "reports/v03-run.log", "a", encoding="utf-8") as log:
        def say(line: str) -> None:
            print(line, end="", flush=True)
            log.write(line)
            log.flush()

        for step in STEPS:
            say(f"\n##### {time.strftime('%Y-%m-%d %H:%M:%S')} start {step}\n")
            p = subprocess.Popen(["cmd", "/c", str(ROOT / "scripts" / step)], cwd=ROOT, env=env, text=True,
                                 encoding="utf-8", errors="replace", stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
            for line in p.stdout:
                say(line)
            code = p.wait()
            say(f"##### {time.strftime('%Y-%m-%d %H:%M:%S')} end {step}, exit code {code}\n")
    return code


if __name__ == "__main__":
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    sys.exit(main())
