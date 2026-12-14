from __future__ import annotations

import os


def chat_model(spec: str | None = None, env_var: str = "AS_JUDGE_MODEL", temperature: float = 0.0):
    """Build a chat model from 'provider:model' (groq | google). Free tiers work."""
    spec = spec or os.getenv(env_var) or "groq:llama-3.3-70b-versatile"
    provider, _, model = spec.partition(":")
    if provider == "groq":
        from langchain_groq import ChatGroq
        return ChatGroq(model=model, temperature=temperature, max_retries=3)
    if provider in {"google", "gemini"}:
        from langchain_google_genai import ChatGoogleGenerativeAI
        return ChatGoogleGenerativeAI(model=model, temperature=temperature, max_retries=3)
    raise ValueError(f"Unknown provider '{provider}' in model spec '{spec}'")
