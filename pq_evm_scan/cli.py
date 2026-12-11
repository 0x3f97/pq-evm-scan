"""Command line entry point.

    pq-evm-scan --rpc URL 0xADDR [0xADDR ...]
    pq-evm-scan --rpc URL --targets targets/mainnet.json --json reports/mainnet.json --md reports/mainnet.md
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import sys

from . import __version__
from .report import table
from .rpc import Rpc
from . import readiness
from .bytecode import analyze_bytecode
from .proxy import detect, read_admin
from .scan import scan


def parent_can_repoint(rpc, parent: str) -> bool:
    """A parent (rollup, verifier router) can re-point to a new verifier if it is
    an upgradeable proxy or has a live owner/admin."""
    code = rpc.code(parent)
    if not code or code == "0x":
        return False
    if detect(rpc, parent, analyze_bytecode(code)).upgradeable:
        return True
    return read_admin(rpc, parent)[0] is not None


def link_parents(results: list[dict]) -> None:
    """A verifier listed with ``parent`` is held in the parent's storage (not a
    bytecode constant), so propagate its families to the parent row."""
    by_addr = {r["address"]: r for r in results}
    for r in results:
        p = by_addr.get((r.get("parent") or {}).get("address", ""))
        if p is None or p is r:
            continue
        child = set(r.get("families", [])) | set(r.get("dependency_families", []))
        extra = (child & readiness.PQ_FAMILIES) - set(p.get("families", []))
        if not extra:
            continue
        p["dependency_families"] = sorted(set(p.get("dependency_families", [])) | extra)
        p.setdefault("storage_dependencies", []).append(r["address"])
        fams = set(p.get("families", [])) | set(p["dependency_families"])
        if p.get("app_category") == "other":
            p["app_category"] = "rollup"
        p["readiness"] = readiness.label(fams, (p.get("proxy") or {}).get("upgradeable", False), False,
                                         "aa" in fams)
        p["recommendations"] = readiness.recommendations(fams)
        p["pq_dependency"] = True


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="pq-evm-scan", description=
        "Read-only post-quantum migration-readiness inventory for EVM contracts.")
    ap.add_argument("addresses", nargs="*")
    ap.add_argument("--rpc", action="append", required=True, help="JSON-RPC URL (repeat for fallbacks)")
    ap.add_argument("--block", default=None, help="block number to pin (default: latest at start)")
    ap.add_argument("--targets", help="JSON list of {address, label, notes}")
    ap.add_argument("--no-source", action="store_true", help="skip Sourcify verified-source lookup")
    ap.add_argument("--follow", type=int, default=1, help="follow hard-wired contract addresses N levels")
    ap.add_argument("--json", dest="json_out", help="write JSON report here")
    ap.add_argument("--md", dest="md_out", help="write Markdown table here")
    args = ap.parse_args(argv)

    targets = [{"address": a} for a in args.addresses]
    if args.targets:
        with open(args.targets) as f:
            targets += json.load(f)
    if not targets:
        ap.error("no addresses")

    rpc = Rpc(args.rpc)
    chain_id = rpc.chain_id()
    rpc.block = args.block if args.block else hex(rpc.block_number())
    results = []
    for t in targets:
        print(f"scanning {t.get('label', '')} {t['address']} ...", file=sys.stderr)
        parent_up = False
        if t.get("parent"):
            parent_up = parent_can_repoint(rpc, t["parent"])
        r = scan(rpc, t["address"], chain_id=chain_id, use_source=not args.no_source, follow_depth=args.follow,
                 parent_upgradeable=parent_up)
        if t.get("parent"):
            r["parent"] = {"address": t["parent"].lower(), "can_repoint": parent_up}
        for k in ("label", "notes"):
            if t.get(k):
                r[k] = t[k]
        results.append(r)

    link_parents(results)
    report = {"tool": "pq-evm-scan", "version": __version__, "chain_id": chain_id,
              "block": int(rpc.block, 16), "generated_utc": dt.datetime.utcnow().strftime("%Y-%m-%dT%H:%M:%SZ"),
              "results": results}
    md = table(results)
    if args.json_out:
        with open(args.json_out, "w") as f:
            json.dump(report, f, indent=2)
    if args.md_out:
        with open(args.md_out, "w") as f:
            f.write(f"Chain {chain_id}, block {int(rpc.block, 16)}\n\n{md}\n")
    if not args.json_out:
        print(json.dumps(report, indent=2))
    print(md, file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
