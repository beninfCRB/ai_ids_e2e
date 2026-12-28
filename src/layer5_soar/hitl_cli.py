#!/usr/bin/env python3
"""
Human-in-the-Loop (HITL) console for the Layer-5 SOAR engine.

Containment actions (block_ip) are queued with status "pending_approval" so an
analyst can confirm the automated decision before the firewall is touched.
This CLI reads the audit log produced by the SOAR engine and lets the analyst
approve or reject pending actions, printing a justification record.

Usage:
    python3 src/layer5_soar/hitl_cli.py list
    python3 src/layer5_soar/hitl_cli.py approve INC-0007
    python3 src/layer5_soar/hitl_cli.py reject  INC-0007 --reason "verified benign scanner"

Audit record fields: ts, incident_id, src_ip, stage, action, status, detail.
"""
from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
AUDIT = ROOT / "results" / "stream_soar_audit.jsonl"


def _read(path: Path) -> list[dict]:
    if not path.exists():
        return []
    out = []
    for line in path.read_text().splitlines():
        if line.strip():
            try:
                out.append(json.loads(line))
            except json.JSONDecodeError:
                continue
    return out


def cmd_list(path: Path) -> None:
    rows = [r for r in _read(path) if r.get("status") == "pending_approval"]
    if not rows:
        print("no pending approvals")
        return
    print(f"{len(rows)} pending approval(s):")
    for r in rows:
        print(
            f"  {r.get('incident_id')}  src={r.get('src_ip')}  "
            f"action={r.get('action')}  detail={r.get('detail')}"
        )


def cmd_decide(path: Path, incident_id: str, approve: bool, reason: str) -> None:
    rows = _read(path)
    matched = 0
    for r in rows:
        if r.get("incident_id") == incident_id and r.get("status") == "pending_approval":
            r["status"] = "approved" if approve else "rejected"
            r["detail"] = (r.get("detail", "") + f" | analyst: {reason}").strip()
            r["decided_at"] = time.time()
            matched += 1
    path.write_text("\n".join(json.dumps(r) for r in rows) + ("\n" if rows else ""))
    print(f"{matched} pending action(s) for {incident_id} marked "
          f"{'approved' if approve else 'rejected'}")
    if matched and approve:
        print("  -> firewall driver would now execute block_ip (see playbook.py IptablesDriver)")


def main() -> None:
    ap = argparse.ArgumentParser(description="HITL console for AI-IDS SOAR")
    ap.add_argument("--audit", default=str(AUDIT))
    sub = ap.add_subparsers(dest="cmd", required=True)

    sub.add_parser("list")
    pa = sub.add_parser("approve")
    pa.add_argument("incident_id")
    pa.add_argument("--reason", default="analyst approved after triage")
    pr = sub.add_parser("reject")
    pr.add_argument("incident_id")
    pr.add_argument("--reason", default="analyst rejected (false positive)")

    args = ap.parse_args()
    path = Path(args.audit)
    if args.cmd == "list":
        cmd_list(path)
    elif args.cmd == "approve":
        cmd_decide(path, args.incident_id, True, args.reason)
    else:
        cmd_decide(path, args.incident_id, False, args.reason)


if __name__ == "__main__":
    main()
