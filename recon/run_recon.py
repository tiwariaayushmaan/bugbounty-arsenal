#!/usr/bin/env python3
"""
Run reconftw against a confirmed scope file, through the policy gateway.

Default behavior prints the plan and runs NOTHING. Choose explicitly:

    --dry-run   run reconftw with its own --dry-run (shows what it would do)
    --execute   actually run reconftw

Usage:
    python3 recon/run_recon.py scope/<program>.scope.json --mode passive
    python3 recon/run_recon.py scope/<program>.scope.json --mode recon \\
        --target example.com --execute
"""
from __future__ import annotations

import argparse
import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from gateway.policy_gateway import PolicyGateway  # noqa: E402
from gateway.scope_loader import ScopeValidationError  # noqa: E402
from recon.planner import (  # noqa: E402
    MODE_FLAGS,
    ReconPlanError,
    partition_hosts,
    plan_recon,
)

DEFAULT_RECONFTW_DIR = Path.home() / "bugbounty-labs" / "reconftw"
EXTRA_PATH = [
    "/opt/homebrew/bin",
    str(Path.home() / "go" / "bin"),
    str(Path.home() / ".cargo" / "bin"),
]


def slug_from_scope(path: Path) -> str:
    name = path.name
    for suffix in (".scope.json", ".json"):
        if name.endswith(suffix):
            return name[: -len(suffix)]
    return path.stem


def filter_outputs(gw: PolicyGateway, recon_root: Path, evidence_dir: Path) -> None:
    """Write scope-filtered host lists so triage never reads out-of-scope hosts.

    "webs/webs_all.txt" is reconftw's own canonical combined list of live
    web targets (webs.txt + webs_uncommon_ports.txt) - it's what reconftw's
    own modules read everywhere else. "webs/webs.txt" alone is only
    populated during subdomain enumeration and can be empty for a plain
    web-mode run against a single host, so it's used only as a fallback,
    matching reconftw's own fallback logic in modules/web.sh.
    """
    sources = [("subdomains/subdomains.txt", "subdomains_subdomains")]
    webs_all = recon_root / "webs" / "webs_all.txt"
    if webs_all.exists() and webs_all.stat().st_size > 0:
        sources.append(("webs/webs_all.txt", "webs_webs"))
    else:
        sources.append(("webs/webs.txt", "webs_webs"))

    for rel, out_label in sources:
        src = recon_root / rel
        if not src.exists():
            continue
        kept, dropped = partition_hosts(gw, src.read_text().splitlines())
        out = evidence_dir / ("in_scope_" + out_label + ".txt")
        out.write_text("\n".join(kept) + ("\n" if kept else ""))
        gw.audit.log(
            event="recon_output_filter",
            source=str(src),
            kept=len(kept),
            dropped=len(dropped),
            dropped_sample=dropped[:20],
        )
        print(f"  {rel}: kept {len(kept)} in-scope, dropped {len(dropped)} -> {out}")


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("scope", help="path to a confirmed scope file")
    ap.add_argument("--mode", required=True, choices=sorted(MODE_FLAGS))
    ap.add_argument("--target", help="root domain (required if scope has several)")
    ap.add_argument("--reconftw-dir", default=str(DEFAULT_RECONFTW_DIR))
    group = ap.add_mutually_exclusive_group()
    group.add_argument("--dry-run", action="store_true")
    group.add_argument("--execute", action="store_true")
    args = ap.parse_args()

    scope_path = Path(args.scope).resolve()
    slug = slug_from_scope(scope_path)
    evidence_dir = ROOT / "evidence" / slug / "recon"

    try:
        gw = PolicyGateway(scope_path, evidence_dir=evidence_dir)
    except ScopeValidationError as e:
        print(f"BLOCKED: {e}")
        return 1

    oos_file = evidence_dir / "out_of_scope.txt"
    list_file = evidence_dir / "targets.txt"
    output_dir = evidence_dir / "reconftw-output"

    try:
        plan = plan_recon(
            gw,
            mode=args.mode,
            target=args.target,
            output_dir=str(output_dir),
            oos_file=str(oos_file),
            list_file=str(list_file),
        )
    except ReconPlanError as e:
        print(f"BLOCKED: {e}")
        return 1

    reconftw_dir = Path(args.reconftw_dir)
    cmd = ["./reconftw.sh"] + plan.argv
    if args.dry_run:
        cmd.append("--dry-run")

    print(f"Program:    {gw.scope.program_name}")
    print(f"Target:     {plan.target} ({plan.kind})")
    print(f"Mode:       {plan.mode}  tags={sorted(plan.technique_tags)}")
    print(f"Rate limit: {plan.rate_limit_rps} req/s")
    print(f"Command:    (cd {reconftw_dir}) {' '.join(cmd)}")
    for w in plan.warnings:
        print(f"WARNING:    {w}")

    if not (args.dry_run or args.execute):
        print("\nPlan only. Re-run with --dry-run or --execute to proceed.")
        return 0

    evidence_dir.mkdir(parents=True, exist_ok=True)
    if plan.oos_lines:
        oos_file.write_text("\n".join(plan.oos_lines) + "\n")
    if plan.list_file_lines:
        list_file.write_text("\n".join(plan.list_file_lines) + "\n")

    if not (reconftw_dir / "reconftw.sh").exists():
        print(f"BLOCKED: reconftw not found at {reconftw_dir}")
        return 1

    env = dict(os.environ)
    env["PATH"] = ":".join(EXTRA_PATH + [env.get("PATH", "")])

    gw.audit.log(
        event="recon_launch",
        program=gw.scope.program_name,
        target=plan.target,
        mode=plan.mode,
        technique_tags=sorted(plan.technique_tags),
        command=cmd,
        dry_run=bool(args.dry_run),
    )
    result = subprocess.run(cmd, cwd=reconftw_dir, env=env)
    gw.audit.log(event="recon_finished", returncode=result.returncode)

    if args.execute and result.returncode == 0:
        print("\nFiltering recon output to in-scope hosts:")
        filter_outputs(gw, output_dir / plan.target, evidence_dir)
    return result.returncode


if __name__ == "__main__":
    sys.exit(main())
