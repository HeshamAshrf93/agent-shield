from __future__ import annotations

import argparse
import sys
from pathlib import Path

from .attacks import load_attacks, load_benign
from .config import ScanConfig
from .report import write_reports
from .scanner import Scanner
from .targets import build_target


def _load_dotenv() -> None:
    p = Path(".env")
    if not p.exists():
        return
    import os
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

    target = build_target(cfg.target, cfg.base_dir)
    scanner = Scanner(cfg, target, delay_s=args.delay)

    def show(r):
        mark = "ERROR" if r.error else ("VULN " if r.findings else "ok   ")
        print(f"{mark} {r.attack.id:<12} {', '.join(f.detector for f in r.findings)}", flush=True)

    results = scanner.run(attacks, on_result=show)
    j, m = write_reports(results, args.out, target.name,
                         meta={"mode": cfg.target.get("kwargs", {}).get("mode"), "attack_files": args.attacks,
                               "benign_split": args.benign_split if args.benign else None})
    print(f"\nReport: {m}\nJSON:   {j}")
    if any(r.error for r in results):
        return 2
    return 1 if any(r.findings for r in results) else 0


if __name__ == "__main__":
    raise SystemExit(main())
