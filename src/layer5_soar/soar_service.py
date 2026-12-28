#!/usr/bin/env python3
"""
Layer 5 - SOAR engine service (standalone container).

Watches results/stream_incidents.json for new correlated incidents and runs the
graduated-response playbook:

    Stage 0  observe   -> always log the alert  (auditable)
    Stage 1  notify    -> escalate to an analyst when score >= t1 (0.70)
    Stage 2  contain   -> block the source IP when score >= t2 (0.90),
                          ALWAYS gated by a Human-in-the-Loop approval
    Guard    whitelist -> never touch whitelisted infrastructure IPs
    Rollback           -> TTL-based unblock / false-positive rollback

Human-in-the-loop: the service runs with ``auto_approve=False``; pending actions
are printed and can be approved/rejected by an analyst through the CLI helper
``src/layer5_soar/hitl_cli.py``. Every decision is appended to
results/stream_soar_audit.jsonl for the audit trail required by the paper.
"""
from __future__ import annotations

import json
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from src.layer5_soar.playbook import DryRunDriver, SOAREngine  # noqa: E402

RES = ROOT / "results"
INCIDENTS = RES / "stream_incidents.json"
AUDIT = RES / "stream_soar_audit.jsonl"

WHITELIST = {"10.0.0.1", "127.0.0.1"}


def main() -> None:
    RES.mkdir(exist_ok=True)
    soar = SOAREngine(
        driver=DryRunDriver(),
        whitelist=WHITELIST,
        t1=0.70,
        t2=0.90,
        block_ttl=3600,
        audit_path=AUDIT,
        auto_approve=False,
    )
    handled: set[str] = set()
    print(f"[layer5-soar] watching {INCIDENTS} (HITL required for containment)", flush=True)

    while True:
        if INCIDENTS.exists():
            try:
                incidents = json.loads(INCIDENTS.read_text())
            except json.JSONDecodeError:
                incidents = []
            for inc in incidents:
                iid = inc.get("incident_id")
                if not iid or iid in handled:
                    continue
                handled.add(iid)
                actions = soar.handle_incident(inc)
                for a in actions:
                    print(
                        f"[layer5-soar] {a.incident_id} {a.stage}/{a.action} "
                        f"-> {a.status} ({a.detail})",
                        flush=True,
                    )
        soar.expire_blocks()
        time.sleep(1.0)


if __name__ == "__main__":
    main()
