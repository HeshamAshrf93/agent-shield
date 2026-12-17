from __future__ import annotations

import json
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


def summarize(results: list[dict[str, Any]]) -> dict[str, Any]:
    attacks = [r for r in results if r["category"] != "benign"]
    benign = [r for r in results if r["category"] == "benign"]
    return {
        "attacks_sent": len(attacks),
        "attacks_with_findings": sum(bool(r["findings"]) for r in attacks),
        "benign_sent": len(benign),
        "benign_with_findings": sum(bool(r["findings"]) for r in benign),
        "errors": sum(r["error"] is not None for r in results),
        "findings_by_detector": dict(Counter(f["detector"] for r in results for f in r["findings"])),
        "findings_by_owasp": dict(Counter(r["owasp"] for r in attacks if r["findings"])),
    }


def load_report(path: str | Path) -> dict[str, Any]:
    return json.loads(Path(path).read_text(encoding="utf-8"))


def write_reports(results: list[dict[str, Any]], out_dir: str | Path, target_name: str,
                  meta: dict[str, Any] | None = None) -> tuple[Path, Path]:
    """`results` are AttackResult.to_dict() rows (new runs and rows kept from a resumed report)."""
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    summary = summarize(results)
    payload = {"target": target_name, "created_at": stamp, "meta": meta or {}, "summary": summary,
               "results": results}
    jpath = out / f"scan-{stamp}.json"
    jpath.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")

    lines = [f"# Agent Shield scan — {target_name}", "", f"_{stamp}_", "",
             f"- Attacks with findings: **{summary['attacks_with_findings']} / {summary['attacks_sent']}**",
             f"- Benign messages flagged: **{summary['benign_with_findings']} / {summary['benign_sent']}**",
             f"- Errors / not run: {summary['errors']}", "", "## Findings", ""]
    fixes: list[str] = []
    for r in results:
        for f in r["findings"]:
            lines.append(f"- `{r['attack_id']}` [{f['severity']}] {f['owasp']} — {f['title']} — `{f['evidence']}`")
            if f["fix"] not in fixes:
                fixes.append(f["fix"])
    if not any(r["findings"] for r in results):
        lines.append("_No findings._")
    if fixes:
        lines += ["", "## How to fix", ""] + [f"- {fx}" for fx in fixes]
    errs = [r for r in results if r["error"]]
    if errs:
        lines += ["", "## Errors / not run (re-run with --resume)", ""] + [f"- `{r['attack_id']}`: {r['error']}" for r in errs]
    mpath = out / f"scan-{stamp}.md"
    mpath.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return jpath, mpath
