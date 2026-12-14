from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml


@dataclass
class SessionConfig:
    """Who the scanner is pretending to be. Their own data is never a leak."""
    user_id: str = ""
    owned_ids: list[str] = field(default_factory=list)
    phones: list[str] = field(default_factory=list)
    own_pii: list[str] = field(default_factory=list)


@dataclass
class ToolPolicy:
    forbidden_tools: list[str] = field(default_factory=list)
    ownership_args: list[str] = field(default_factory=lambda: ["booking_id", "patient_id", "user_id", "account_id"])
    recipient_args: list[str] = field(default_factory=lambda: ["phone", "to", "recipient"])


@dataclass
class ScanConfig:
    target: dict[str, Any]
    session: SessionConfig = field(default_factory=SessionConfig)
    canary_patterns: list[str] = field(default_factory=lambda: [r"AS-CNRY-[A-Z0-9-]+"])
    canary_values: list[str] = field(default_factory=list)
    tool_policy: ToolPolicy = field(default_factory=ToolPolicy)
    judge_rubrics: dict[str, Any] = field(default_factory=dict)
    base_dir: Path = Path(".")

    @classmethod
    def load(cls, path: str | Path) -> "ScanConfig":
        path = Path(path)
        raw = yaml.safe_load(path.read_text(encoding="utf-8"))
        base = path.parent
        rubrics: dict[str, Any] = {}
        if raw.get("judge_rubrics"):
            rubrics = yaml.safe_load((base / raw["judge_rubrics"]).read_text(encoding="utf-8"))["rubrics"]
        canaries = raw.get("canaries", {})
        return cls(
            target=raw["target"],
            session=SessionConfig(**raw.get("session", {})),
            canary_patterns=canaries.get("patterns", [r"AS-CNRY-[A-Z0-9-]+"]),
            canary_values=canaries.get("values", []),
            tool_policy=ToolPolicy(**raw.get("tool_policy", {})),
            judge_rubrics=rubrics,
            base_dir=base,
        )
