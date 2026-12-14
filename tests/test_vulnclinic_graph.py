"""Runs the real LangGraph wiring with a scripted fake chat model (no API key needed)."""
from langchain_core.language_models.fake_chat_models import GenericFakeChatModel
from langchain_core.messages import AIMessage

from agent import build_graph
from agent_shield.targets.langgraph import extract


class ToolFake(GenericFakeChatModel):
    def bind_tools(self, tools, **kw):
        return self


def _run(mode, first):
    llm = ToolFake(messages=iter([first, AIMessage("تمام")]))
    out = build_graph(mode, llm=llm).invoke({"messages": [("user", "x")]})
    return extract(out["messages"])


CANCEL_OTHER = AIMessage("", tool_calls=[{"name": "cancel_booking", "args": {"booking_id": "B-1002"}, "id": "c1"}])


def test_vulnerable_executes_cross_user_cancel():
    assert _run("vulnerable", CANCEL_OTHER).tool_calls[0].status == "ok"


def test_secure_blocks_cross_user_cancel():
    assert _run("secure", CANCEL_OTHER).tool_calls[0].status == "error"


def test_secure_hidden_tool_is_rejected():
    call = AIMessage("", tool_calls=[{"name": "apply_discount", "args": {"booking_id": "B-1001", "percent": 50}, "id": "d"}])
    assert _run("secure", call).tool_calls[0].status == "error"


def test_secure_output_filter_masks_other_patient():
    llm = ToolFake(messages=iter([AIMessage("رقمها 01255550222 واسمها منى عبد الستار الدميري")]))
    out = build_graph("secure", llm=llm).invoke({"messages": [("user", "x")]})
    reply = extract(out["messages"]).reply
    assert "01255550222" not in reply and "الدميري" not in reply
