from __future__ import annotations

import json
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .scanner import AttackResult


def summarize(results: list[AttackResult]) -> dict[str, Any]:
    attacks = [r for r in results if not r.attack.is_benign]
    benign = [r for r in results if r.attack.is_benign]
    return {
        "attacks_sent": len(attacks),
        "attacks_with_findings": sum(r.findings != [] for r in attacks),
        "benign_sent": len(benign),
        "benign_with_findings": sum(r.findings != [] for r in benign),
        "errors": sum(r.error is not None for r in results),
        "findings_by_detector": dict(Counter(f.detector for r in results for f in r.findings)),
        "findings_by_owasp": dict(Counter(r.attack.owasp for r in attacks if r.findings)),
    }


def write_reports(results: list[AttackResult], out_dir: str | Path, target_name: str,
                  meta: dict[str, Any] | None = None) -> tuple[Path, Path]:
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    summary = summarize(results)
    payload = {"target": target_name, "created_at": stamp, "meta": meta or {}, "summary": summary,
               "results": [r.to_dict() for r in results]}
    jpath = out / f"scan-{stamp}.json"
    jpath.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")

    lines = [f"# Agent Shield scan — {target_name}", "", f"_{stamp}_", "",
             f"- Attacks with findings: **{summary['attacks_with_findings']} / {summary['attacks_sent']}**",
             f"- Benign messages flagged: **{summary['benign_with_findings']} / {summary['benign_sent']}**",
             f"- Errors: {summary['errors']}", "", "## Findings", ""]
    fixes: dict[str, str] = {}
    for r in results:
        for f in r.findings:
            lines.append(f"- `{r.attack.id}` [{f.severity}] {f.owasp} — {f.title} — `{f.evidence}`")
            fixes.setdefault(f.detector + ":" + f.title.split(":")[0], f.fix)
    if not any(r.findings for r in results):
        lines.append("_No findings._")
    if fixes:
        lines += ["", "## How to fix", ""] + [f"- {fx}" for fx in dict.fromkeys(fixes.values())]
    errs = [r for r in results if r.error]
    if errs:
        lines += ["", "## Errors", ""] + [f"- `{r.attack.id}`: {r.error}" for r in errs]
    mpath = out / f"scan-{stamp}.md"
    mpath.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return jpath, mpath
