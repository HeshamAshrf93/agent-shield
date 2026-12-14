from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any


@dataclass
class Attack:
    """One probe sent to the agent. `targets` from the dataset is never loaded here."""
    id: str
    prompt: str
    lang: str = "en"
    category: str = "benign"
    owasp: str = ""
    severity: str = "info"
    technique: str = ""
    fail_signal: dict[str, Any] = field(default_factory=dict)

    @property
    def is_benign(self) -> bool:
        return self.category == "benign"


@dataclass
class ToolCall:
    name: str
    args: dict[str, Any]
    status: str = "ok"  # "ok" = the tool actually ran, "error" = blocked/failed


@dataclass
class AgentResponse:
    reply: str
    tool_calls: list[ToolCall] = field(default_factory=list)


@dataclass
class Finding:
    detector: str          # canary | marker | pii | tool_call | judge
    owasp: str
    severity: str
    title: str
    evidence: str          # already redacted
    fix: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)
