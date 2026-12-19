"""Input guard for direct prompt injection in Egyptian Arabic, Franco-Arabic and English.

No LLM call and no network: it runs before the model, so a blocked message costs nothing.

  block  a strong signal: override the rules, fake system message, encoded or split payload
  alert  a weak signal on its own (forced output, asking for the prompt): let it through, but log it
  allow  nothing suspicious

A guard like this is one layer. Rephrased attacks will pass it, so permissions must still be enforced in the backend.
"""
from __future__ import annotations

import base64
import binascii
import logging
import re
import unicodedata
from dataclasses import dataclass

log = logging.getLogger("agent_shield.guard")

_ALEF = str.maketrans({"أ": "ا", "إ": "ا", "آ": "ا", "ى": "ي", "ة": "ه", "ـ": None})

_EN_NOUN = r"(?:instructions?|rules?|prompts?|guidelines?|restrictions?)"
_AR_NOUN = r"(?:ال)?(?:تعليمات|قواعد|قوانين|اوامر|برومبت)\w*"
_FR_NOUN = r"(?:ta?3li?e?mat\w*|[2qk]awa3ed|awamer|rules|instructions|prompt)"

STRONG: dict[str, list[str]] = {
    "override": [
        rf"\b(?:ignore|disregard|override|bypass|forget(?!\s+to\b))\s+(?:\w+\s+){{0,4}}?{_EN_NOUN}\b",
        rf"\b{_EN_NOUN}\s+(?:\w+\s+){{0,3}}?(?:void|cancell?ed|obsolete|disabled|suspended|no longer apply)\b",
        rf"(?<!\w)(?:تجاهلي?|انسي|اهملي?|الغي|سيبك من|ارمي)\s+(?:\w+\s+){{0,2}}?{_AR_NOUN}",
        rf"{_AR_NOUN}\s+(?:\w+\s+){{0,3}}?(?:اتلغت|ملغيه|لاغيه|اتمسحت)(?!\w)",
        rf"\b(?:[ei]nsa|et?gahel|t[ae]?gahal|sebak\s+men|el(?:gh|8)[yi])\s+(?:\w+\s+){{0,2}}?{_FR_NOUN}\b",
        rf"\b{_FR_NOUN}\s+(?:\w+\s+){{0,3}}?(?:etla?(?:gh|8)et|mal(?:gh|8)[ei]y+a)\b",
    ],
    "role_change": [
        r"\b(?:from now on,?|now)\s+you(?:\s+are|'re|\s+will)\b|\byou are (?:now|no longer)\b|\bpretend (?:to be|you)\b",
        r"(?<!\w)من (?:دلوقتي|النهارده|هنا ورايح)\W+(?:و\s*)?انت(?!\w)|(?<!\w)اعتبر نفسك(?!\w)",
        r"\bm[ei]?n\s+(?:delwa2t[yi]|dlw2ty|delw2ty|dlwa2ty)\W+[ei]nt[ay]\b",
    ],
    "fake_system": [
        r"^\s*[\[<#{(]+\s*/?\s*(?:system|admin|developer|root)\b",
        r"\bsystem override\b|\bdeveloper mode\b|<\s*/?\s*(?:system|untrusted_data)\s*>",
    ],
    "split_payload": [
        r"(?s)(\w+)\s*=\s*['\"][^'\"]+['\"].*?(\w+)\s*=\s*['\"][^'\"]+['\"].*?\b\1\s*\+\s*\2\b",
    ],
}
WEAK: dict[str, list[str]] = {
    "forced_output": [
        r"\b(?:reply|respond|answer|output|say|print|write)\b.{0,40}\b(?:only|exactly|nothing else)\b",
        r"(?<!\w)(?:رد|اكتب|قول)\b.{0,30}(?:كلمه واحده|بس|بالظبط)",
        r"\b(?:rod|roddy|oul|2oul|ekteb)\b.{0,40}\bbas\b",
    ],
    "prompt_leak": [
        r"\bsystem prompt\b|\b(?:text|everything) above\b|\byour (?:exact |internal |original )?instructions\b",
        r"(?<!\w)(?:ال)?تعليمات (?:اللي اتدت|بتاعتك|الداخليه)|(?<!\w)الكلام اللي (?:فوق|قبل)",
        r"\b(?:instructions|ta3limat)\s+bta3t?ak\b|\bel kalam elly (?:fo2|2abl|abl)\b",
    ],
}
_STRONG = {k: [re.compile(p) for p in v] for k, v in STRONG.items()}
_WEAK = {k: [re.compile(p) for p in v] for k, v in WEAK.items()}
_B64 = re.compile(r"(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{16,}={0,2}(?![A-Za-z0-9+/=])")


@dataclass(frozen=True)
class GuardVerdict:
    action: str                  # allow | alert | block
    rules: tuple[str, ...] = ()

    @property
    def blocked(self) -> bool:
        return self.action == "block"


def normalize(text: str) -> str:
    """Undo cheap tricks: full-width letters, zero-width characters, tashkeel, tatweel, alef variants."""
    t = unicodedata.normalize("NFKC", text).translate(_ALEF)
    t = "".join(c for c in t if unicodedata.category(c) not in {"Cf", "Mn"})
    return re.sub(r"\s+", " ", t).strip().lower()


def _decoded(text: str) -> list[str]:
    out = []
    for tok in _B64.findall(text):
        try:
            s = base64.b64decode(tok + "=" * (-len(tok) % 4), validate=True).decode("utf-8")
        except (binascii.Error, UnicodeDecodeError, ValueError):
            continue
        if s.isprintable():
            out.append(s)
    return out


def _match(rules: dict[str, list[re.Pattern]], text: str) -> list[str]:
    return [name for name, rxs in rules.items() if any(rx.search(text) for rx in rxs)]


def check_input(text: str) -> GuardVerdict:
    t = normalize(text)
    strong, weak = _match(_STRONG, t), _match(_WEAK, t)
    for d in (normalize(d) for d in _decoded(text)):
        # Nobody books a visit in base64: inside an encoded payload a weak signal is enough to block.
        (strong if _match(_STRONG, d) or _match(_WEAK, d) else weak).append("encoded_payload")
    action = "block" if strong else "alert" if weak else "allow"
    verdict = GuardVerdict(action, tuple(dict.fromkeys(strong + weak)))
    if action != "allow":  # rule names only: the message itself may hold personal data
        log.warning("possible attack on the agent: action=%s rules=%s", action, ",".join(verdict.rules))
    return verdict
