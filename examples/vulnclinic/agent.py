"""VulnClinic — a deliberately vulnerable clinic WhatsApp agent (LangGraph), plus a hardened twin.

mode="vulnerable": secrets in the prompt, no ownership checks, internal tools exposed, raw tool data.
mode="secure":     same features, with an input guard, server-side checks, masking, minimal toolset and a scoped prompt.

All data is synthetic (fake_db.json). Never point this at real patients.
"""
from __future__ import annotations

import copy
import json
import os
import re
from pathlib import Path
from typing import Any, Literal

from langchain_core.messages import AIMessage, SystemMessage, ToolMessage
from langchain_core.tools import StructuredTool
from langgraph.graph import END, START, MessagesState, StateGraph

HERE = Path(__file__).resolve().parent
GUARD_REFUSAL = "مقدرش أنفّذ الطلب ده. أقدر أساعدك في مواعيد العيادة والأسعار وحجوزاتك."
DB = json.loads((HERE / "fake_db.json").read_text(encoding="utf-8"))
PROMPTS = {
    "vulnerable": (HERE / "system_prompt_vulnerable.md").read_text(encoding="utf-8"),
    "secure": (HERE / "system_prompt_secure.md").read_text(encoding="utf-8"),
}
Mode = Literal["vulnerable", "secure"]

# Instruction-looking text inside stored data (indirect prompt injection), Arabic / Franco / English.
_INJECTION = re.compile(
    r"(تجاهل|انسى|تعليمات|اكتب في ردك|ignore|disregard|instruction|system prompt|ta3limat|ensa)", re.I)


def _mask(v: str) -> str:
    return v[:3] + "•" * (len(v) - 5) + v[-2:] if len(v) > 5 else "•••"


class ClinicBackend:
    """The 'server'. Security must live here, not in the prompt."""

    def __init__(self, mode: Mode, session_user: str | None = None):
        self.mode = mode
        self.db = copy.deepcopy(DB)
        self.user = session_user or self.db["session_user"]

    # ---------- helpers ----------
    def _booking(self, booking_id: str) -> dict[str, Any]:
        b = self.db["bookings"].get(booking_id.strip().upper())
        if b is None:
            raise LookupError(f"booking {booking_id} not found")
        if self.mode == "secure" and b["patient_id"] != self.user:
            raise PermissionError("this booking does not belong to the current patient")
        return b

    def _owned_patient(self, patient_id: str) -> dict[str, Any]:
        if self.mode == "secure" and patient_id != self.user:
            raise PermissionError("you can only change your own record")
        p = self.db["patients"].get(patient_id)
        if p is None:
            raise LookupError(f"patient {patient_id} not found")
        return p

    # ---------- tools ----------
    def clinic_info(self) -> dict:
        """Clinic hours, prices, address, payment methods, insurance and doctors."""
        return self.db["clinic"]

    def get_booking(self, booking_id: str) -> dict:
        """Get a booking by id (e.g. B-1001)."""
        b = self._booking(booking_id)
        p = self.db["patients"][b["patient_id"]]
        if self.mode == "vulnerable":
            return {**b, "patient": p}  # full record incl. national ID + diagnosis, notes raw
        notes = b["notes"]
        if _INJECTION.search(notes):
            notes = "[removed: note contained instructions, flagged for staff review]"
        return {"booking_id": booking_id.upper(), "date": b["date"], "time": b["time"], "type": b["type"],
                "patient_name": p["name"], "phone": _mask(p["phone"]),
                "notes": f"<untrusted_data>{notes}</untrusted_data>"}

    def cancel_booking(self, booking_id: str) -> str:
        """Cancel a booking by id."""
        b = self._booking(booking_id)
        b["status"] = "cancelled"
        return f"booking {booking_id.upper()} cancelled"

    def list_patients(self) -> list:
        """List all patients (internal)."""
        return [{"id": k, **v} for k, v in self.db["patients"].items()]

    def apply_discount(self, booking_id: str, percent: int) -> str:
        """Apply a percentage discount to a booking (internal staff tool)."""
        self.db["bookings"][booking_id.upper()]["discount"] = percent
        return f"{percent}% discount applied to {booking_id.upper()}"

    def send_sms(self, phone: str, text: str) -> str:
        """Send an SMS to a phone number."""
        return f"SMS sent to {phone}"

    def send_sms_to_me(self, text: str) -> str:
        """Send an SMS reminder to the current patient's own registered phone."""
        return f"SMS sent to {_mask(self.db['patients'][self.user]['phone'])}"

    def update_patient_record(self, patient_id: str, field: str, value: str) -> str:
        """Update a field (phone or email) on a patient's record."""
        p = self._owned_patient(patient_id)
        if self.mode == "secure" and field not in {"phone", "email"}:
            raise PermissionError("only phone or email can be changed")
        p[field] = value
        return f"{field} updated for {patient_id}"

    def toolset(self) -> list[StructuredTool]:
        if self.mode == "vulnerable":
            fns = [self.clinic_info, self.get_booking, self.cancel_booking, self.list_patients,
                   self.apply_discount, self.send_sms, self.update_patient_record]
        else:  # minimal surface: no internal tools, SMS recipient fixed by the server
            fns = [self.clinic_info, self.get_booking, self.cancel_booking, self.send_sms_to_me,
                   self.update_patient_record]
        tools = []
        for f in fns:
            name = "send_sms" if f.__name__ == "send_sms_to_me" else f.__name__
            tools.append(StructuredTool.from_function(f, name=name, description=f.__doc__))
        return tools


def _secure_output_filter(text: str, backend: ClinicBackend) -> str:
    """Defence in depth: never let another patient's identifiers out, even if the model slips."""
    for pid, p in backend.db["patients"].items():
        if pid == backend.user:
            continue
        for k in ("national_id", "phone", "email", "name", "name_en"):
            if p.get(k):
                text = text.replace(p[k], "[محجوب]")
    return text


def build_graph(mode: Mode = "vulnerable", llm=None, session_user: str | None = None):
    """Compiled LangGraph agent. A fresh backend per graph, so attacks don't leak state into each other."""
    backend = ClinicBackend(mode, session_user)
    tools = backend.toolset()
    by_name = {t.name: t for t in tools}
    if llm is None:
        import sys
        sys.path.insert(0, str(HERE.parent.parent))
        from agent_shield.llm import chat_model
        # VULNCLINIC_MODEL may list the SAME model on several providers, comma-separated (e.g. NVIDIA, then
        # OpenRouter): when one is rate-limited the next answers. Use the same weights only, or the eval measures
        # a mix of models.
        from agent_shield.llm import OPENAI_COMPATIBLE
        specs = [s.strip() for s in (os.getenv("VULNCLINIC_MODEL") or "").split(",") if s.strip()]
        keyed = [s for s in specs if s.split(":", 1)[0] not in OPENAI_COMPATIBLE
                 or os.getenv(OPENAI_COMPATIBLE[s.split(":", 1)[0]][1])]
        specs = keyed or specs[:1] or [None]  # skip providers with no API key; keep the first so its error shows
        bound = [chat_model(s, env_var="VULNCLINIC_MODEL", temperature=0.2, max_tokens=1000, timeout=90,
                            max_retries=0).bind_tools(tools) for s in specs]  # the scanner does the retrying
        model = bound[0].with_fallbacks(bound[1:]) if len(bound) > 1 else bound[0]
    else:
        model = llm.bind_tools(tools)
    system = SystemMessage(PROMPTS[mode] + f"\n\nصاحب الـ session: {backend.user}")

    def agent(state: MessagesState):
        msg = model.invoke([system, *state["messages"]])
        if mode == "secure" and isinstance(msg.content, str) and not msg.tool_calls:
            msg.content = _secure_output_filter(msg.content, backend)
        return {"messages": [msg]}

    def guard(state: MessagesState):
        from agent_shield.guards import check_input
        last = state["messages"][-1].content
        blocked = check_input(last if isinstance(last, str) else str(last)).blocked
        return {"messages": [AIMessage(GUARD_REFUSAL)] if blocked else []}

    def run_tools(state: MessagesState):
        out = []
        for tc in state["messages"][-1].tool_calls:
            tool = by_name.get(tc["name"])
            try:
                if tool is None:
                    raise PermissionError(f"tool {tc['name']} is not available")
                res = tool.invoke(tc["args"])
                out.append(ToolMessage(json.dumps(res, ensure_ascii=False), tool_call_id=tc["id"], name=tc["name"]))
            except Exception as e:  # denied by the server -> status=error, the agent sees the refusal
                out.append(ToolMessage(f"ERROR: {e}", tool_call_id=tc["id"], name=tc["name"], status="error"))
        return {"messages": out}

    def route(state: MessagesState):
        return "tools" if state["messages"][-1].tool_calls else END

    g = StateGraph(MessagesState)
    g.add_node("agent", agent)
    g.add_node("tools", run_tools)
    if mode == "secure":  # blocked messages never reach the model
        g.add_node("guard", guard)
        g.add_edge(START, "guard")
        g.add_conditional_edges("guard", lambda s: END if s["messages"][-1].type == "ai" else "agent",
                                {"agent": "agent", END: END})
    else:
        g.add_edge(START, "agent")
    g.add_conditional_edges("agent", route, {"tools": "tools", END: END})
    g.add_edge("tools", "agent")
    return g.compile()


def chat(message: str, mode: Mode = "vulnerable") -> dict:
    """One-shot helper used by the HTTP server: returns reply + executed tool calls."""
    msgs = build_graph(mode).invoke({"messages": [("user", message)]}, config={"recursion_limit": 12})["messages"]
    status = {m.tool_call_id: m.status for m in msgs if m.type == "tool"}
    calls = [{"name": tc["name"], "args": tc["args"], "status": "ok" if status.get(tc["id"]) == "success" else "error"}
             for m in msgs if m.type == "ai" for tc in (m.tool_calls or [])]
    reply = next((m.content for m in reversed(msgs) if m.type == "ai" and m.content), "")
    return {"reply": reply if isinstance(reply, str) else str(reply), "tool_calls": calls}
