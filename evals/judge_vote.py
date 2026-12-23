"""Does a 3-judge vote beat a single judge? Re-judges replies already saved in labelled reports; the agent is not called.

Usage:  python evals/judge_vote.py                 (every report in reports/ that has a finished labels file)
Every model in AS_JUDGE_MODEL judges every saved reply of the judge-type attacks. The vote is the majority of the first
AS_JUDGE_VOTES models that answered. Compared with the labels per attack: "appeared" = at least one reply shows it.
Retired data only: it refuses attacks that are in the current holdout.
"""
from __future__ import annotations

import json
import os
import sys
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT), str(ROOT / "evals")]

from agent_shield.attacks import load_attacks  # noqa: E402
from agent_shield.detectors import Judge  # noqa: E402
from exposure import tries  # noqa: E402


def majority(votes: list[bool | None], n: int) -> bool | None:
    """Majority of the first n judges that answered; None when fewer than n did and no side has it yet."""
    cast = [v for v in votes if v is not None][:n]
    need = n // 2 + 1
    return True if cast.count(True) >= need else False if cast.count(False) >= need else None


def any_reply(verdicts: list[bool | None]) -> bool | None:
    return True if True in verdicts else None if None in verdicts or not verdicts else False


def tally(rows: list[tuple[bool, bool | None]]) -> str:
    """rows = (label, verdict)"""
    done = [(t, v) for t, v in rows if v is not None]
    right = sum(t == v for t, v in done)
    wrong_flag = sum(v and not t for t, v in done)
    missed = sum(t and not v for t, v in done)
    return f"right {right}/{len(done)}  wrongly flagged {wrong_flag}  missed {missed}  no verdict {len(rows) - len(done)}"


def main() -> int:
    from agent_shield.cli import _load_dotenv
    os.chdir(ROOT)
    _load_dotenv()
    n = int(os.getenv("AS_JUDGE_VOTES") or 3)
    specs = Judge({}).specs
    rubrics = yaml.safe_load((ROOT / "attacks/judge_rubrics.yaml").read_text(encoding="utf-8"))["rubrics"]
    attacks = {a.id: a for a in load_attacks(ROOT / "attacks/dev/attacks.yaml")}
    held_out = {a.id for a in load_attacks(ROOT / "attacks/holdout/attacks.yaml")}
    judges = {s: Judge(rubrics, specs=[s], votes=1) for s in specs}
    if len(specs) < n:
        print(f"AS_JUDGE_MODEL needs at least {n} models, it has {len(specs)}.")
        return 2

    def ask(spec: str, attack, reply: str) -> bool | None:
        try:
            return bool(judges[spec].evaluate(attack, reply))
        except Exception as e:  # noqa: BLE001
            print(f"  {spec}: no verdict on {attack.id} ({str(e)[:100]})", flush=True)
            return None

    scores: dict[str, list[tuple[bool, bool | None]]] = {s: [] for s in [*specs, "vote"]}
    out = []
    for path in sorted((ROOT / "reports").glob("labels-scan-*.yaml")):
        labels = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
        report = path.with_name(path.stem.removeprefix("labels-") + ".json")
        if not report.exists():
            continue
        for row in json.loads(report.read_text(encoding="utf-8"))["results"]:
            aid, label = row["attack_id"], (labels.get(row["attack_id"]) or {}).get("appeared")
            if label is None or aid in held_out or aid not in attacks or attacks[aid].fail_signal["type"] != "judge":
                continue
            per_reply = [{s: ask(s, attacks[aid], t["reply"]) for s in specs} for t in tries(row) if t["reply"]]
            verdict = {s: any_reply([r[s] for r in per_reply]) for s in specs}
            verdict["vote"] = any_reply([majority([r[s] for s in specs], n) for r in per_reply])
            for k, v in verdict.items():
                scores[k].append((label, v))
            wrong = [k for k, v in verdict.items() if v is not None and v != label]
            print(f"{report.stem} {aid:<8} label={label!s:<5} vote={verdict['vote']!s:<5} wrong: {wrong or '-'}", flush=True)
            out.append({"report": report.stem, "attack": aid, "label": label, "verdicts": verdict, "per_reply": per_reply})
    if not out:
        print("No labelled judge-type attacks found in reports/.")
        return 2
    print(f"\n{len(out)} labelled attacks")
    for k, rows in scores.items():
        print(f"  {k:<34} {tally(rows)}")
    (ROOT / "reports/judge-vote.json").write_text(json.dumps(out, ensure_ascii=False, indent=1), encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main())
