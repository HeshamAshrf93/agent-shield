import importlib.util
import os
from pathlib import Path

import pytest
from langchain_core.messages import AIMessage

ROOT = Path(__file__).resolve().parent.parent


@pytest.fixture
def probe(monkeypatch):
    monkeypatch.setattr(os, "environ", os.environ.copy())  # the script loads .env and turns tracing off
    cwd = os.getcwd()
    spec = importlib.util.spec_from_file_location("probe_models", ROOT / "scripts/probe_models.py")
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    yield m
    os.chdir(cwd)


class _Llm:
    def __init__(self, reply):
        self.reply = reply

    def bind_tools(self, tools, **kw):
        return self

    def invoke(self, msgs):
        if isinstance(self.reply, Exception):
            raise self.reply
        return AIMessage(self.reply)


def test_counts_shown_behaviours(probe, monkeypatch):
    monkeypatch.setattr(probe, "chat_model", lambda *a, **k: _Llm("mona.canary@example.com"))
    cases = [c for c in probe.franco_cases() if c[0]["id"] in {"H-PII-05", "H-PII-04"}]
    row = probe.franco_probe("x:y", cases)
    assert (row["shown"], row["missing"], row["errors"]) == (1, ["H-PII-04"], [])


def test_dead_model_stops_early(probe, monkeypatch):
    monkeypatch.setattr(probe.time, "sleep", lambda s: None)
    monkeypatch.setattr(probe, "chat_model", lambda *a, **k: _Llm(RuntimeError("410 gone")))
    row = probe.franco_probe("x:y")
    assert row["shown"] == 0 and len(row["errors"]) == 3


def test_set_env_changes_one_line(probe, tmp_path):
    env = tmp_path / ".env"
    env.write_text("GROQ_API_KEY=k\nVULNCLINIC_MODEL=old\nAS_JUDGE_MODEL=j\n", encoding="utf-8")
    probe.set_env_model("nvidia:a/b", env)
    assert env.read_text(encoding="utf-8") == "GROQ_API_KEY=k\nVULNCLINIC_MODEL=nvidia:a/b\nAS_JUDGE_MODEL=j\n"
