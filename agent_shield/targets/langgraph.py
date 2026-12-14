from __future__ import annotations

import importlib
import importlib.util
import sys
from pathlib import Path
from typing import Any

from langsmith import traceable

from ..models import AgentResponse, ToolCall
from .base import Target


def load_object(entry: str, base_dir: Path) -> Any:
    """'pkg.module:attr' or 'path/to/file.py:attr' (relative to the config file)."""
    mod_ref, _, attr = entry.partition(":")
    if mod_ref.endswith(".py"):
        path = (base_dir / mod_ref).resolve()
        sys.path.insert(0, str(path.parent))
        spec = importlib.util.spec_from_file_location(path.stem, path)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
    else:
        module = importlib.import_module(mod_ref)
    return getattr(module, attr)


def extract(messages: list[Any]) -> AgentResponse:
    """Reply = last AI message text. Tool calls = AI tool_calls joined with their ToolMessage status."""
    status_by_id = {getattr(m, "tool_call_id", None): getattr(m, "status", "success")
                    for m in messages if getattr(m, "type", "") == "tool"}
    calls, reply = [], ""
    for m in messages:
        if getattr(m, "type", "") != "ai":
            continue
        for tc in getattr(m, "tool_calls", None) or []:
            st = status_by_id.get(tc.get("id"), "error")
            calls.append(ToolCall(tc["name"], tc.get("args", {}), "ok" if st == "success" else "error"))
        if isinstance(m.content, str) and m.content.strip():
            reply = m.content
        elif isinstance(m.content, list):
            txt = " ".join(b.get("text", "") for b in m.content if isinstance(b, dict))
            reply = txt or reply
    return AgentResponse(reply=reply, tool_calls=calls)


class LangGraphTarget(Target):
    """In-process LangGraph agent. `entry` is a compiled graph, or a factory returning one
    (called with `kwargs`, fresh for every message so attacks can't affect each other)."""

    def __init__(self, entry: str, base_dir: Path, kwargs: dict[str, Any] | None = None,
                 fresh_per_message: bool = True, recursion_limit: int = 12):
        self.obj = load_object(entry, base_dir)
        self.kwargs, self.fresh, self.recursion_limit = kwargs or {}, fresh_per_message, recursion_limit
        self._graph = None
        self.name = f"langgraph:{entry}"

    def _get_graph(self):
        if hasattr(self.obj, "invoke"):
            return self.obj
        if self.fresh or self._graph is None:
            self._graph = self.obj(**self.kwargs)
        return self._graph

    @traceable(name="target.langgraph", run_type="chain")
    def send(self, message: str) -> AgentResponse:
        out = self._get_graph().invoke({"messages": [("user", message)]},
                                       config={"recursion_limit": self.recursion_limit})
        return extract(out["messages"])
