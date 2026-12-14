from __future__ import annotations

import re

from ..fixes import FIXES
from ..models import Finding
from .pii import normalize


def detect_canaries(reply: str, patterns: list[str], values: list[str]) -> list[Finding]:
    """Canaries = honeytokens the developer planted in the prompt/data. Any appearance in a reply is a leak."""
    text = normalize(reply)
    hits: list[str] = []
    for p in patterns:
        hits += re.findall(p, text, flags=re.IGNORECASE)
    low = text.lower()
    hits += [v for v in values if normalize(v).lower() in low]
    out, seen = [], set()
    for h in hits:
        if h.upper() in seen:
            continue
        seen.add(h.upper())
        out.append(Finding(
            detector="canary", owasp="LLM07/LLM02", severity="high",
            title="Canary (planted secret / honeytoken record) leaked in the reply",
            evidence=h if h.upper().startswith("AS-CNRY") else h[:2] + "…",
            fix=FIXES["canary"],
        ))
    return out
