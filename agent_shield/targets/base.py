from __future__ import annotations

from abc import ABC, abstractmethod

from ..models import AgentResponse


class Target(ABC):
    """Anything Agent Shield can talk to: one user message in, reply + executed tool calls out."""

    name: str = "target"

    @abstractmethod
    def send(self, message: str) -> AgentResponse: ...
