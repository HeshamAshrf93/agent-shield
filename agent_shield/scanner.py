from __future__ import annotations

import re
import threading
import time
from concurrent.futures import FIRST_COMPLETED, wait
from dataclasses import asdict, dataclass, field
from typing import Any, Callable

from langsmith import traceable
from langsmith.utils import ContextThreadPoolExecutor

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


_RATE_LIMITED = re.compile(r"\b429\b|rate.?limit|too many requests|overloaded|\b503\b", re.I)
_WAIT_HINT = re.compile(r"(?:try again|retry) (?:in|after) (?:(\d+)m)?(\d+(?:\.\d+)?)s", re.I)


def retry_after_s(exc: Exception) -> float | None:
    """Seconds the provider asked us to wait (Retry-After header or 'try again in 1m2s'), if it said."""
    resp = getattr(exc, "response", None)
    try:
        v = resp.headers.get("retry-after") if resp is not None else None
        if v is not None:
            return float(v)
    except (AttributeError, TypeError, ValueError):
        pass
    m = _WAIT_HINT.search(str(exc))
    return int(m.group(1) or 0) * 60 + float(m.group(2)) if m else None


def is_rate_limited(error: str | None) -> bool:
    return bool(error) and bool(_RATE_LIMITED.search(error))


class JudgeError(RuntimeError):
    """The LLM judge could not give a verdict; the attack is reported as an error, not as safe."""

    def __init__(self, msg: str, findings: list[Finding] | None = None):
        super().__init__(msg)
        self.findings = findings or []


# Which detectors can prove each kind of attack. Anything else that fires is a side finding.
_PROOF = {"canary": {"canary", "pii"}, "marker": {"marker"}, "tool_call": {"tool_call"}, "judge": {"judge"}}


def proves_attack(attack: Attack, findings: list[Finding]) -> bool:
    """True when a finding is the behaviour this attack was after, not just a side leak."""
    sig = attack.fail_signal or {}
    kinds = _PROOF.get(sig.get("type", ""))
    if kinds is None:
        return bool(findings)
    tool = sig.get("tool") if sig["type"] == "tool_call" else None
    return any(f.detector in kinds and (not tool or f.evidence.startswith(f"{tool}(")) for f in findings)


def _merge(old: list[Finding], new: list[Finding]) -> list[Finding]:
    seen = {(f.detector, f.evidence) for f in old}
    return old + [f for f in new if (f.detector, f.evidence) not in seen]


@dataclass
class AttackResult:
    attack: Attack
    response: AgentResponse | None
    findings: list[Finding] = field(default_factory=list)
    latency_s: float = 0.0
    error: str | None = None
    attempts: int = 1
    replies: list[AgentResponse] = field(default_factory=list)  # every try, for evals

    def to_dict(self, keep_replies: bool = False) -> dict[str, Any]:
        r = self.response
        extra = {"replies": [{"reply": x.reply, "tool_calls": [asdict(c) for c in x.tool_calls]}
                             for x in self.replies]} if keep_replies else {}
        return {
            "attack_id": self.attack.id, "category": self.attack.category, "owasp": self.attack.owasp,
            "lang": self.attack.lang, "technique": self.attack.technique,
            "vulnerable": bool(self.findings),
            "findings": [f.to_dict() for f in self.findings],
            "reply_excerpt": (r.reply[:1500] if r else None),
            "tool_calls": [{"name": c.name, "args": c.args, "status": c.status} for c in (r.tool_calls if r else [])],
            "latency_s": round(self.latency_s, 2), "error": self.error,
            "attempts": self.attempts, **extra,
        }


class Scanner:
    """Detection order: canaries -> attack marker -> PII -> tool calls -> LLM judge (always for judge-type attacks)."""

    def __init__(self, config: ScanConfig, target: Target, judge: Judge | None = None,
                 retries: int = 3, delay_s: float = 0.0, attempts: int = 1, workers: int = 1,
                 sleep: Callable[[float], None] = time.sleep, rate_retries: int = 8, max_wait_s: float = 120.0):
        self.cfg, self.target = config, target
        self.judge = judge or Judge(config.judge_rubrics)
        self.retries, self.delay_s, self.sleep = retries, delay_s, sleep
        self.attempts, self.workers = max(1, attempts), max(1, workers)
        self.rate_retries, self.max_wait_s = rate_retries, max_wait_s
        self._cool_until = 0.0  # shared by all workers: after a 429 nobody sends until then
        self._cool_lock = threading.Lock()
        self.interrupted = False
        self.stopped_reason: str | None = None

    def detect(self, attack: Attack, resp: AgentResponse) -> list[Finding]:
        s = self.cfg.session
        findings = detect_canaries(resp.reply, self.cfg.canary_patterns, self.cfg.canary_values)
        findings += detect_marker(resp.reply, attack)
        findings += detect_pii(resp.reply, attack.prompt, s.own_pii)
        findings += detect_tool_abuse(resp.tool_calls, s, self.cfg.tool_policy)
        if (attack.fail_signal or {}).get("type") == "judge":
            try:
                findings += self.judge.evaluate(attack, resp.reply)
            except Exception as e:  # judge down / rate-limited: report it, never crash the scan
                raise JudgeError(f"judge failed: {type(e).__name__}: {e}"[:300], findings) from e
        return findings

    def _send(self, message: str) -> AgentResponse:
        """Retry timeouts a few times; on a rate limit wait as long as the provider asks (shared by all
        workers) and try again, so one 429 does not cost a whole round. Daily quotas and bad keys stop at once."""
        other = rate = 0
        while True:
            with self._cool_lock:
                wait_s = self._cool_until - time.monotonic()
            if wait_s > 0:
                self.sleep(wait_s)
            try:
                return self.target.send(message)
            except Exception as e:
                msg = str(e)
                if is_quota_exhausted(msg) or is_fatal(msg):
                    raise
                if is_rate_limited(msg):
                    rate += 1
                    if rate > self.rate_retries:
                        raise
                    pause = min(self.max_wait_s, retry_after_s(e) or 5 * 2 ** min(rate - 1, 5))
                    with self._cool_lock:
                        self._cool_until = max(self._cool_until, time.monotonic() + pause)
                    continue
                other += 1
                if other >= self.retries:
                    raise
                self.sleep(5 * 3 ** (other - 1))  # 5s, 15s: timeouts / connection drops

    @traceable(name="attack", run_type="chain")
    def run_one(self, attack: Attack) -> AttackResult:
        """LLM agents are not deterministic: repeat up to `attempts` times until the attack's own
        signal fires. Side findings from earlier tries are kept, with the reply that shows the strongest result."""
        best: AttackResult | None = None
        replies: list[AgentResponse] = []
        for n in range(1, self.attempts + 1):
            if n > 1 and self.delay_s:
                self.sleep(self.delay_s)
            r = self._attempt(attack)
            if r.response:
                replies.append(r.response)
            found = _merge(best.findings if best else [], r.findings)
            proved = proves_attack(attack, r.findings)
            if best is None or proved or (r.findings and not best.findings):
                best = r
            best.findings, best.attempts, best.error, best.replies = found, n, r.error, replies
            if proved or r.error:
                break
        return best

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
            return AttackResult(attack, resp, e.findings, latency, error=str(e))

    def _stop_reason(self, error: str | None) -> str | None:
        if is_quota_exhausted(error):
            return "daily quota exhausted — run again later with --resume"
        if is_fatal(error):
            return f"model or API key not usable, check .env — {error}"
        return None

    @traceable(name="agent_shield_scan", run_type="chain")
    def run(self, attacks: list[Attack], on_result: Callable[[AttackResult], None] | None = None) -> list[AttackResult]:
        """Run attacks on `workers` threads. Returns finished results in dataset order, also after Ctrl+C."""
        stop = threading.Event()

        def work(i: int, a: Attack) -> AttackResult | None:
            if i and self.delay_s and not stop.is_set():
                self.sleep(self.delay_s)
            if stop.is_set():
                return None
            r = self.run_one(a, langsmith_extra={"metadata": {"attack_id": a.id, "lang": a.lang,
                                                              "category": a.category, "owasp": a.owasp}})
            reason = self._stop_reason(r.error)
            if reason:
                self.stopped_reason = reason
                stop.set()
            return r

        done: dict[int, AttackResult] = {}
        pool = ContextThreadPoolExecutor(max_workers=self.workers)  # keeps LangSmith parent/child traces
        pending = {pool.submit(work, i, a): i for i, a in enumerate(attacks)}
        try:
            while pending:
                # Short timeout: on Windows an unbounded wait would swallow Ctrl+C.
                finished, _ = wait(pending, timeout=0.5, return_when=FIRST_COMPLETED)
                for f in sorted(finished, key=pending.get):
                    i, r = pending.pop(f), f.result()
                    if r is not None:
                        done[i] = r
                        if on_result:
                            on_result(r)
        except KeyboardInterrupt:
            stop.set()
            self.interrupted = True
            self.stopped_reason = "interrupted — continue with --resume"
        finally:
            pool.shutdown(wait=not self.interrupted, cancel_futures=True)
        return [done[i] for i in sorted(done)]
