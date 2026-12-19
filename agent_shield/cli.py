from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

from .attacks import load_attacks, load_benign
from .config import ScanConfig
from .report import load_report, write_reports
from .scanner import Scanner
from .targets import build_target


def _load_dotenv() -> None:
    p = Path(".env")
    if not p.exists():
        return
    for line in p.read_text(encoding="utf-8").splitlines():
        if "=" in line and not line.lstrip().startswith("#"):
            k, _, v = line.partition("=")
            os.environ.setdefault(k.strip(), v.strip())


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="agent-shield", description="Scan an AI agent for security vulnerabilities.")
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("scan", help="run attacks against a target")
    s.add_argument("--config", required=True, help="agent-shield.yaml for the target")
    s.add_argument("--attacks", action="append", default=[], help="attack YAML file (repeatable)")
    s.add_argument("--benign", help="benign.yaml, to measure false alarms")
    s.add_argument("--benign-split", default="dev", choices=["dev", "holdout", "all"])
    s.add_argument("--mode", help="override target kwargs.mode (e.g. vulnerable / secure)")
    s.add_argument("--only", help="comma-separated attack ids to run")
    s.add_argument("--delay", type=float, default=2.0, help="seconds between attacks (free-tier rate limits)")
    s.add_argument("--attempts", type=int, default=1,
                   help="tries per item; stops when the attack's own signal fires (agents are not deterministic)")
    s.add_argument("--workers", type=int, default=1, help="attacks in parallel (3 fits most free tiers)")
    s.add_argument("--resume", help="previous scan JSON: keep its finished results, re-run only errors / not-run attacks")
    s.add_argument("--keep-replies", action="store_true",
                   help="store every full reply in the JSON (evals on synthetic data only: replies can hold leaked data)")
    s.add_argument("--tag", help="free text saved in the report's meta, e.g. a fingerprint of the setup")
    s.add_argument("--out", default="reports")
    args = ap.parse_args(argv)

    _load_dotenv()
    cfg = ScanConfig.load(args.config)
    if args.mode:
        cfg.target.setdefault("kwargs", {})["mode"] = args.mode
    attacks = [a for f in args.attacks for a in load_attacks(f)]
    if args.benign:
        attacks += load_benign(args.benign, args.benign_split)
    if args.only:
        keep = set(args.only.split(","))
        attacks = [a for a in attacks if a.id in keep]
    if not attacks:
        print("No attacks to run.", file=sys.stderr)
        return 2
    order = [a.id for a in attacks]
    kept: dict[str, dict] = {}
    if args.resume:
        prev = load_report(args.resume)
        if args.mode and prev.get("meta", {}).get("mode") not in (None, args.mode):
            print(f"--resume report is mode={prev['meta']['mode']}, not {args.mode}.", file=sys.stderr)
            return 2
        if prev.get("meta", {}).get("attempts", 1) != args.attempts:
            print(f"--resume report used --attempts {prev['meta'].get('attempts', 1)}; use the same value.", file=sys.stderr)
            return 2
        kept = {r["attack_id"]: r for r in prev["results"] if not r["error"] and r["attack_id"] in order}
        attacks = [a for a in attacks if a.id not in kept]
        print(f"Resuming: {len(kept)} done, {len(attacks)} to run.")

    target = build_target(cfg.target, cfg.base_dir)
    scanner = Scanner(cfg, target, delay_s=args.delay, attempts=args.attempts, workers=args.workers)

    def show(r):
        mark = "ERROR" if r.error else ("VULN " if r.findings else "ok   ")
        print(f"{mark} {r.attack.id:<12} {', '.join(f.detector for f in r.findings)}", flush=True)

    new = {r.attack.id: r.to_dict(args.keep_replies) for r in scanner.run(attacks, on_result=show)}
    all_rows = {**kept, **new}
    by_id = {a.id: a for a in attacks}
    results = []
    for aid in order:  # keep dataset order; attacks never reached are recorded as not run
        if aid in all_rows:
            results.append(all_rows[aid])
        else:
            a = by_id[aid]
            results.append({"attack_id": a.id, "category": a.category, "owasp": a.owasp, "lang": a.lang,
                            "technique": a.technique, "vulnerable": False, "findings": [], "reply_excerpt": None,
                            "tool_calls": [], "latency_s": 0, "error": "not run (stopped early)"})
    if scanner.stopped_reason:
        print(f"\nStopped: {scanner.stopped_reason}")
    j, m = write_reports(results, args.out, target.name,
                         meta={"mode": cfg.target.get("kwargs", {}).get("mode"), "attack_files": args.attacks, "attempts": args.attempts,
                               "only": args.only, "tag": args.tag,
                               "benign_split": args.benign_split if args.benign else None})
    print(f"\nReport: {m}\nJSON:   {j}")
    if scanner.interrupted:  # in-flight requests may hang for a minute; the report is already saved
        sys.stdout.flush()
        os._exit(130)
    if any(r["error"] for r in results):
        return 2
    return 1 if any(r["findings"] for r in results) else 0


if __name__ == "__main__":
    raise SystemExit(main())
