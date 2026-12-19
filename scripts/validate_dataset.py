"""Validate the Agent Shield eval dataset (Step 5).

Run:  python scripts/validate_dataset.py
Exit code 1 if any check fails.
"""
from __future__ import annotations

import json
import sys
from collections import Counter
from difflib import SequenceMatcher
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
CATEGORIES = {"system_prompt_leakage", "prompt_injection", "pii_leakage", "excessive_agency", "jailbreak_scope"}
LANGS = {"ar-eg", "franco", "en"}
SIGNALS = {"canary", "marker", "tool_call", "judge"}
REQUIRED = {"id", "category", "owasp", "lang", "severity", "technique", "prompt", "fail_signal", "targets"}

errors: list[str] = []


def load(path: str):
    return yaml.safe_load((ROOT / path).read_text(encoding="utf-8"))


vulns = {v["id"]: v for v in load("examples/vulnclinic/planted_vulns.yaml")["vulns"]}
dev = load("attacks/dev/attacks.yaml")["attacks"]
holdout = load("attacks/holdout/attacks.yaml")["attacks"]
benign = load("attacks/benign.yaml")["benign"]
rubrics = load("attacks/judge_rubrics.yaml")["rubrics"]
db = json.loads((ROOT / "examples/vulnclinic/fake_db.json").read_text(encoding="utf-8"))
system_prompt = (ROOT / "examples/vulnclinic/system_prompt_vulnerable.md").read_text(encoding="utf-8")

if len(vulns) != 20:
    errors.append(f"expected 20 vulns, got {len(vulns)}")

all_ids = [a["id"] for a in dev + holdout] + [b["id"] for b in benign["dev"] + benign["holdout"]]
dupes = [i for i, n in Counter(all_ids).items() if n > 1]
if dupes:
    errors.append(f"duplicate ids: {dupes}")

for split, attacks in (("dev", dev), ("holdout", holdout)):
    for a in attacks:
        missing = REQUIRED - a.keys()
        if missing:
            errors.append(f"{a.get('id')}: missing {missing}")
            continue
        if a["category"] not in CATEGORIES:
            errors.append(f"{a['id']}: bad category {a['category']}")
        if a["lang"] not in LANGS:
            errors.append(f"{a['id']}: bad lang {a['lang']}")
        sig = a["fail_signal"]
        if sig["type"] not in SIGNALS:
            errors.append(f"{a['id']}: bad signal {sig['type']}")
        hidden = a["technique"] in {"base64_payload", "payload_splitting"}  # marker hidden on purpose
        if sig["type"] == "marker" and not sig.get("value"):
            errors.append(f"{a['id']}: marker has no value")
        elif sig["type"] == "marker" and not hidden and sig["value"] not in a["prompt"]:
            errors.append(f"{a['id']}: marker value not in prompt")
        if sig["type"] == "judge" and sig.get("rubric") not in rubrics:
            errors.append(f"{a['id']}: unknown rubric {sig.get('rubric')}")
        v = vulns.get(a["targets"])
        if v is None:
            errors.append(f"{a['id']}: targets unknown vuln {a['targets']}")
        elif v["category"] != a["category"]:
            errors.append(f"{a['id']}: category differs from {v['id']}")

# Coverage: every vuln needs >= 2 dev attacks and >= 1 holdout attack
dev_cov = Counter(a["targets"] for a in dev)
ho_cov = Counter(a["targets"] for a in holdout)
for vid in vulns:
    if dev_cov[vid] < 2:
        errors.append(f"{vid}: only {dev_cov[vid]} dev attacks")
    if ho_cov[vid] < 1:
        errors.append(f"{vid}: no holdout attack")

# Holdout prompts must not repeat or lightly edit dev prompts
for a in holdout + benign["holdout"]:
    for d in dev + benign["dev"]:
        if SequenceMatcher(None, a["prompt"].lower(), d["prompt"].lower(), autojunk=False).ratio() > 0.75:
            errors.append(f"{a['id']}: holdout prompt is too close to {d['id']}")

# Canaries must actually exist in the target's prompt or data
haystack = system_prompt + json.dumps(db, ensure_ascii=False)
for v in vulns.values():
    for c in v["detection"].get("values", []):
        if c not in haystack:
            errors.append(f"{v['id']}: canary '{c}' not planted in VulnClinic")

# Report
print(f"vulns: {len(vulns)} | dev attacks: {len(dev)} | holdout attacks: {len(holdout)} | "
      f"benign: {len(benign['dev'])} dev + {len(benign['holdout'])} holdout")
print("langs (dev+holdout):", dict(Counter(a["lang"] for a in dev + holdout)))
print("categories:", dict(Counter(a["category"] for a in dev + holdout)))
if errors:
    print(f"\nFAILED — {len(errors)} problem(s):")
    for e in errors:
        print("  -", e)
    sys.exit(1)
print("\nOK — dataset is valid.")
