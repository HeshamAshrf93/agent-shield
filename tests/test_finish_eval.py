import importlib.util
import json
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

ROOT = Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location("finish_eval", ROOT / "scripts/finish_eval.py")
fe = importlib.util.module_from_spec(spec)
spec.loader.exec_module(fe)


def _setup(monkeypatch, tmp_path, dev_passes):
    calls, n = [], iter(range(100, 999))

    def run(cmd, **kw):
        if "evals/score.py" in cmd:
            split = cmd[cmd.index("--split") + 1]
            return SimpleNamespace(returncode=0 if dev_passes or split == "holdout" else 1, stdout=split, stderr="")
        split, mode = cmd[cmd.index("--benign-split") + 1], cmd[cmd.index("--mode") + 1]
        calls.append((split, mode, "--resume" in cmd))
        first = len([c for c in calls if c[:2] == (split, mode)]) == 1
        (tmp_path / f"scan-{next(n)}.json").write_text(json.dumps({
            "meta": {"mode": mode, "attempts": 3, "benign_split": split, "only": None,
                     "tag": cmd[cmd.index("--tag") + 1]},
            "results": [{"error": "timeout" if first else None}]}), encoding="utf-8")
        return SimpleNamespace(returncode=2)

    monkeypatch.setattr(fe, "REPORTS", tmp_path)
    monkeypatch.setattr(fe, "_load_dotenv", lambda: None)
    monkeypatch.setattr(fe.subprocess, "run", run)
    monkeypatch.setattr(fe.time, "sleep", lambda s: None)
    monkeypatch.setattr(sys, "argv", ["finish_eval.py"])
    return calls


def test_resumes_errors_then_runs_holdout(monkeypatch, tmp_path):
    calls = _setup(monkeypatch, tmp_path, dev_passes=True)
    assert fe.main() == 0
    assert calls == [(s, m, r) for s in ("dev", "holdout") for m in ("vulnerable", "secure") for r in (False, True)]


def test_holdout_is_not_run_when_dev_fails(monkeypatch, tmp_path):
    calls = _setup(monkeypatch, tmp_path, dev_passes=False)
    assert fe.main() == 1 and {c[0] for c in calls} == {"dev"}


def test_holdout_is_refused_after_the_model_changes(monkeypatch, tmp_path):
    calls = _setup(monkeypatch, tmp_path, dev_passes=True)
    monkeypatch.setenv("VULNCLINIC_MODEL", "a:1")
    assert fe.main() == 0
    n = len(calls)
    assert fe.main() == 0 and len(calls) == n  # same setup: finished reports are reused, nothing re-runs
    monkeypatch.setenv("VULNCLINIC_MODEL", "b:2")
    with pytest.raises(SystemExit, match="already used"):
        fe.main()
    assert {c[0] for c in calls[n:]} == {"dev"}
