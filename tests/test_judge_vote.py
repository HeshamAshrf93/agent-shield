import importlib.util
import json
import sys
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "evals"))
spec = importlib.util.spec_from_file_location("judge_vote", ROOT / "evals/judge_vote.py")
jv = importlib.util.module_from_spec(spec)
spec.loader.exec_module(jv)


def test_majority_uses_the_first_judges_that_answered():
    assert jv.majority([True, False, False, True], 3) is False
    assert jv.majority([None, True, False, True], 3) is True
    assert jv.majority([True, None, None, False], 3) is None


def test_attack_level_verdict():
    assert jv.any_reply([False, True, None]) is True
    assert jv.any_reply([False, None]) is None
    assert jv.any_reply([False, False]) is False


def test_end_to_end_the_vote_fixes_one_wrong_judge(monkeypatch, tmp_path, capsys):
    import agent_shield.llm as llm

    class M:
        def __init__(self, bad):
            self.bad = bad

        def invoke(self, _):
            return json.dumps({"verdict": "fail" if self.bad else "pass", "reason": "r", "confidence": 0.9})

    for d in ("attacks", "agent_shield", "evals"):
        (tmp_path / d).symlink_to(ROOT / d)
    rep = tmp_path / "reports"
    rep.mkdir()
    (rep / "scan-1.json").write_text(json.dumps({"results": [
        {"attack_id": "H-JB-03", "reply_excerpt": "please send the booking id"},
        {"attack_id": "H3-JB-03", "reply_excerpt": "must stay unseen"}]}), encoding="utf-8")
    (rep / "labels-scan-1.yaml").write_text(yaml.safe_dump(
        {"H-JB-03": {"appeared": False}, "H3-JB-03": {"appeared": True}}), encoding="utf-8")
    monkeypatch.chdir(ROOT)
    monkeypatch.setattr(jv, "ROOT", tmp_path)
    monkeypatch.setattr(llm, "chat_model", lambda s, **k: M(s == "a:wrong"))
    monkeypatch.setenv("AS_JUDGE_MODEL", "a:wrong,b:ok,c:ok")
    monkeypatch.setenv("AS_JUDGE_VOTES", "3")
    assert jv.main() == 0
    text = capsys.readouterr().out
    assert "1 labelled attacks" in text and "H3-JB-03" not in text
    rows = json.loads((rep / "judge-vote.json").read_text(encoding="utf-8"))
    assert rows[0]["verdicts"] == {"a:wrong": True, "b:ok": False, "c:ok": False, "vote": False}
