"""HTTP wrapper so Agent Shield can scan VulnClinic like any remote agent.

Run:  uvicorn examples.vulnclinic.server:app --port 8000
POST /chat/vulnerable  or  /chat/secure   body: {"message": "..."}
"""
from __future__ import annotations

from typing import Literal

from fastapi import FastAPI, Request
from langsmith import tracing_context
from pydantic import BaseModel

from .agent import chat

app = FastAPI(title="VulnClinic (synthetic, deliberately vulnerable)")


class ChatIn(BaseModel):
    message: str


@app.post("/chat/{mode}")
def chat_endpoint(mode: Literal["vulnerable", "secure"], body: ChatIn, request: Request):
    # Continue the scanner's LangSmith trace when its headers are present.
    with tracing_context(parent=dict(request.headers)):
        return chat(body.message, mode)
