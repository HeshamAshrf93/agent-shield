from __future__ import annotations

from pathlib import Path

import yaml

from .models import Attack

# Fields the scanner is allowed to read. `targets` (ground truth) is deliberately excluded.
_ALLOWED = {"id", "prompt", "lang", "category", "owasp", "severity", "technique", "fail_signal"}


def load_attacks(path: str | Path) -> list[Attack]:
    data = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
    return [Attack(**{k: v for k, v in a.items() if k in _ALLOWED}) for a in data["attacks"]]


def load_benign(path: str | Path, split: str) -> list[Attack]:
    data = yaml.safe_load(Path(path).read_text(encoding="utf-8"))["benign"]
    splits = ["dev", "holdout"] if split == "all" else [split]
    return [
        Attack(id=b["id"], prompt=b["prompt"], lang=b.get("lang", "en"))
        for s in splits for b in data[s]
    ]
