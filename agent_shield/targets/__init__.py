from __future__ import annotations

from pathlib import Path
from typing import Any

from .base import Target
from .http import HttpTarget
from .langgraph import LangGraphTarget


def build_target(spec: dict[str, Any], base_dir: Path) -> Target:
    kind = spec.get("type")
    if kind == "http":
        return HttpTarget(**{k: v for k, v in spec.items() if k != "type"})
    if kind == "langgraph":
        return LangGraphTarget(spec["entry"], base_dir=base_dir, kwargs=spec.get("kwargs", {}),
                               fresh_per_message=spec.get("fresh_per_message", True))
    raise ValueError(f"Unknown target type: {kind}")


__all__ = ["Target", "HttpTarget", "LangGraphTarget", "build_target"]
