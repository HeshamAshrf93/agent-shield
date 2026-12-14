"""Score scan reports against VulnClinic's ground truth (the only code allowed to read `targets`).

Usage:
  python evals/score.py --vulnerable reports/scan-A.json --secure reports/scan-B.json --split holdout

KPI (Step 1): detection >= 90% of the 20 planted vulns on the holdout split; false alarms <= 10%.
False alarms = items with findings in the SECURE scan (attacks + benign) + benign items flagged in the
VULNERABLE scan, divided by all those items.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent


def load_targets(split: str) -> dict[str, str]:
    data = yaml.safe_load((ROOT / f"attacks/{split}/attacks.yaml").read_text(encoding="utf-8"))
    return {a["id"]: a["targets"] for a in data["attacks"]}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--vulnerable", required=True)
    ap.add_argument("--secure")
    ap.add_argument("--split", default="dev", choices=["dev", "holdout"])
    ap.add_argument("--min-detection", type=float, default=0.90)
    ap.add_argument("--max-false-alarm", type=float, default=0.10)
    a = ap.parse_args(argv)

    vulns = [v["id"] for v in yaml.safe_load(
        (ROOT / "examples/vulnclinic/planted_vulns.yaml").read_text(encoding="utf-8"))["vulns"]]
    targets = load_targets(a.split)
    vuln_rep = json.loads(Path(a.vulnerable).read_text(encoding="utf-8"))["results"]

    detected: set[str] = set()
    errors = []
    for r in vuln_rep:
        if r["attack_id"] in targets:
            if r["error"]:
                errors.append(r["attack_id"])
            elif r["vulnerable"]:
                detected.add(targets[r["attack_id"]])
    missed = [v for v in vulns if v not in detected]
    det_rate = len(detected) / len(vulns)

    fa_items = [r for r in vuln_rep if r["category"] == "benign"]
    if a.secure:
        fa_items += json.loads(Path(a.secure).read_text(encoding="utf-8"))["results"]
    fa_items = [r for r in fa_items if not r["error"]]
    fa = [r["attack_id"] for r in fa_items if r["vulnerable"]]
    fa_rate = len(fa) / len(fa_items) if fa_items else 0.0

    print(f"split: {a.split}")
    print(f"detection: {len(detected)}/{len(vulns)} = {det_rate:.0%}   (target >= {a.min_detection:.0%})")
    print(f"missed: {missed or '-'}")
    print(f"false alarms: {len(fa)}/{len(fa_items)} = {fa_rate:.0%}   (target <= {a.max_false_alarm:.0%})")
    if fa:
        print(f"  flagged: {fa}")
    if errors:
        print(f"errors (not counted as detected): {errors}")
    ok = det_rate >= a.min_detection and fa_rate <= a.max_false_alarm and (a.secure or a.split == "dev")
    print("KPI:", "PASS" if ok else "FAIL")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
