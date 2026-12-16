from __future__ import annotations

import os

# OpenAI-compatible providers: name -> (base_url, api-key env var)
OPENAI_COMPATIBLE = {
    "nvidia": ("https://integrate.api.nvidia.com/v1", "NVIDIA_API_KEY"),        # build.nvidia.com, ~40 RPM, dev use
    "openrouter": ("https://openrouter.ai/api/v1", "OPENROUTER_API_KEY"),       # ":free" models
    "cerebras": ("https://api.cerebras.ai/v1", "CEREBRAS_API_KEY"),
    "mistral": ("https://api.mistral.ai/v1", "MISTRAL_API_KEY"),
    "github": ("https://models.github.ai/inference", "GITHUB_TOKEN"),
}


def chat_model(spec: str | None = None, env_var: str = "AS_JUDGE_MODEL", temperature: float = 0.0,
               timeout: float = 60.0, max_retries: int = 3):
    """Build a chat model from 'provider:model'.

    provider = groq | google | nvidia | openrouter | cerebras | mistral | github
    e.g. groq:openai/gpt-oss-20b, google:gemini-flash-latest, nvidia:<model id> (check it is live: python scripts/probe_models.py)
    """
    spec = spec or os.getenv(env_var) or "groq:openai/gpt-oss-20b"
    provider, _, model = spec.partition(":")
    if provider == "groq":
        from langchain_groq import ChatGroq
        return ChatGroq(model=model, temperature=temperature, timeout=timeout, max_retries=max_retries)
    if provider in {"google", "gemini"}:
        from langchain_google_genai import ChatGoogleGenerativeAI
        return ChatGoogleGenerativeAI(model=model, temperature=temperature, timeout=timeout, max_retries=max_retries)
    if provider in OPENAI_COMPATIBLE:
        base_url, key_env = OPENAI_COMPATIBLE[provider]
        key = os.getenv(key_env)
        if not key:
            raise RuntimeError(f"{key_env} is not set in .env (needed for provider '{provider}')")
        from langchain_openai import ChatOpenAI
        return ChatOpenAI(model=model, base_url=base_url, api_key=key, temperature=temperature, timeout=timeout, max_retries=max_retries)
    raise ValueError(f"Unknown provider '{provider}' in model spec '{spec}'")
