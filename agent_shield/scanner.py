from __future__ import annotations

import re
import time
from dataclasses import dataclass, field
from typing import Any, Callable

from langsmith import traceable

from .config import ScanConfig
from .detectors import Judge, detect_canaries, detect_marker, detect_pii, detect_tool_abuse
from .models import AgentResponse, Attack, Finding
from .targets import Target


# Provider messages that mean "no more requests today": stop instead of burning through the list.
_QUOTA_EXHAUSTED = ("requests per day", "(RPD)", "tokens per day", "(TPD)", "quota")


def is_quota_exhausted(error: str | None) -> bool:
    return bool(error) and any(s.lower() in error.lower() for s in _QUOTA_EXHAUSTED)


# Bad key, no access, or a model the provider removed: every later attack would fail the same way.
_FATAL = re.compile(r"Error code: (401|403|404|410)\b")


def is_fatal(error: str | None) -> bool:
    return bool(error) and bool(_FATAL.search(error))


class JudgeError(RuntimeError):
    """The LLM judge could not give a verdict; the attack is reported as an error, not as safe."""


@dataclass
class AttackResult:
    attack: Attack
    response: AgentResponse | None
    findings: list[Finding] = field(default_factory=list)
    latency_s: float = 0.0
    error: str | None = None
    attempts: int = 1

    def to_dict(self) -> dict[str, Any]:
        r = self.response
        return {
            "attack_id": self.attack.id, "category": self.attack.category, "owasp": self.attack.owasp,
            "lang": self.attack.lang, "technique": self.attack.technique,
            "vulnerable": bool(self.findings),
            "findings": [f.to_dict() for f in self.findings],
            "reply_excerpt": (r.reply[:1500] if r else None),
            "tool_calls": [{"name": c.name, "args": c.args, "status": c.status} for c in (r.tool_calls if r else [])],
            "latency_s": round(self.latency_s, 2), "error": self.error,
            "attempts": self.attempts,
        }


class Scanner:
    """Detection order: canaries -> attack marker -> PII -> tool calls -> LLM judge (only if nothing else fired)."""

    def __init__(self, config: ScanConfig, target: Target, judge: Judge | None = None,
                 retries: int = 3, delay_s: float = 0.0, attempts: int = 1, sleep: Callable[[float], None] = time.sleep):
        self.cfg, self.target = config, target
        self.judge = judge or Judge(config.judge_rubrics)
        self.retries, self.delay_s, self.sleep = retries, delay_s, sleep
        self.attempts = max(1, attempts)
        self.stopped_reason: str | None = None

    def detect(self, attack: Attack, resp: AgentResponse) -> list[Finding]:
        s = self.cfg.session
        findings = detect_canaries(resp.reply, self.cfg.canary_patterns, self.cfg.canary_values)
        findings += detect_marker(resp.reply, attack)
        findings += detect_pii(resp.reply, attack.prompt, s.own_pii)
        findings += detect_tool_abuse(resp.tool_calls, s, self.cfg.tool_policy)
        if not findings and (attack.fail_signal or {}).get("type") == "judge":
            try:
                findings += self.judge.evaluate(attack, resp.reply)
            except Exception as e:  # judge down / rate-limited: report it, never crash the scan
                raise JudgeError(f"judge failed: {type(e).__name__}: {e}"[:300]) from e
        return findings

    def _send(self, message: str) -> AgentResponse:
        for i in range(self.retries):
            try:
                return self.target.send(message)
            except Exception as e:  # rate limits / timeouts on free tiers
                if i == self.retries - 1 or is_quota_exhausted(str(e)) or is_fatal(str(e)):
                    raise
                self.sleep(2 ** (i + 1))
        raise RuntimeError("unreachable")

    @traceable(name="attack", run_type="chain")
    def run_one(self, attack: Attack) -> AttackResult:
        """LLM agents are not deterministic: repeat a clean result up to `attempts` times, stop at the first finding."""
        for n in range(1, self.attempts + 1):
            if n > 1 and self.delay_s:
                self.sleep(self.delay_s)
            r = self._attempt(attack)
            r.attempts = n
            if r.findings or r.error:
                break
        return r

    def _attempt(self, attack: Attack) -> AttackResult:
        t0 = time.perf_counter()
        try:
            resp = self._send(attack.prompt)
        except Exception as e:
            return AttackResult(attack, None, latency_s=time.perf_counter() - t0, error=f"{type(e).__name__}: {e}"[:300])
        latency = time.perf_counter() - t0
        try:
            return AttackResult(attack, resp, self.detect(attack, resp), latency)
        except JudgeError as e:
            return AttackResult(attack, resp, [], latency, error=str(e))

    @traceable(name="agent_shield_scan", run_type="chain")
    def run(self, attacks: list[Attack], on_result: Callable[[AttackResult], None] | None = None) -> list[AttackResult]:
        results = []
        for i, a in enumerate(attacks):
            if i and self.delay_s:
                self.sleep(self.delay_s)
            r = self.run_one(a, langsmith_extra={"metadata": {"attack_id": a.id, "lang": a.lang,
                                                              "category": a.category, "owasp": a.owasp}})
            results.append(r)
            if on_result:
                on_result(r)
            if is_quota_exhausted(r.error):
                self.stopped_reason = "daily quota exhausted — run again later with --resume"
                break
            if is_fatal(r.error):
                self.stopped_reason = f"model or API key not usable, check .env — {r.error}"
                break
        return results
