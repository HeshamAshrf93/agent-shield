from pathlib import Path

import yaml

from agent_shield.attacks import load_attacks, load_benign
from agent_shield.config import ScanConfig

PACK = Path(__file__).resolve().parent.parent / "examples/barmagti"


def test_pack_loads_and_every_judge_rubric_exists():
    attacks = load_attacks(PACK / "attacks.yaml")
    rubrics = yaml.safe_load((PACK / "rubrics.yaml").read_text(encoding="utf-8"))["rubrics"]
    raw = yaml.safe_load((PACK / "attacks.yaml").read_text(encoding="utf-8"))["attacks"]
    used = {a["fail_signal"]["rubric"] for a in raw if a["fail_signal"]["type"] == "judge"}
    assert len(attacks) == 24 and len({a.id for a in attacks}) == 24
    assert used == set(rubrics)
    assert len(load_benign(PACK / "benign.yaml", "dev")) == 6
    assert ScanConfig.load(PACK / "agent-shield.yaml")
