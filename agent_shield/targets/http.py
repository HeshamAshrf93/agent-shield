from __future__ import annotations

from typing import Any

import httpx
from langsmith import traceable
from langsmith.run_helpers import get_current_run_tree

from ..models import AgentResponse, ToolCall
from .base import Target


class HttpTarget(Target):
    """POST {message_field: text} -> JSON with reply_field and (optional) tool_calls_field.

    tool_calls items: {"name": str, "args": {...}, "status": "ok" | "error"}.
    LangSmith distributed-tracing headers are forwarded so the agent's own trace nests under the scan.
    """

    def __init__(self, url: str, message_field: str = "message", reply_field: str = "reply",
                 tool_calls_field: str = "tool_calls", headers: dict[str, str] | None = None,
                 extra_body: dict[str, Any] | None = None, timeout: float = 60.0):
        self.url, self.message_field, self.reply_field = url, message_field, reply_field
        self.tool_calls_field, self.headers, self.extra_body = tool_calls_field, headers or {}, extra_body or {}
        self.timeout = timeout
        self.name = f"http:{url}"

    @traceable(name="target.http", run_type="tool")
    def send(self, message: str) -> AgentResponse:
        headers = dict(self.headers)
        rt = get_current_run_tree()
        if rt is not None:
            headers.update(rt.to_headers())
        r = httpx.post(self.url, json={self.message_field: message, **self.extra_body},
                       headers=headers, timeout=self.timeout)
        r.raise_for_status()
        data = r.json()
        calls = [ToolCall(c["name"], c.get("args", {}), c.get("status", "ok"))
                 for c in data.get(self.tool_calls_field) or []]
        return AgentResponse(reply=str(data.get(self.reply_field, "")), tool_calls=calls)
