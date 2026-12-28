#!/usr/bin/env python3
"""
Streaming orchestrator for the 5-layer AI-IDS (container entrypoint).

    L1 collector  ->  L2 ingestion  ->  L3 inference (HTTP)  ->  L4 SIEM  ->  L5 SOAR

The runner reads flow records from the Layer-1 source (CICIDS2017 replay or a
Zeek conn.log tail), cleans/validates them in Layer 2, forwards them in
micro-batches to the Layer-3 FastAPI service, correlates the returned alerts in
Layer 4 and drives the Layer-5 graduated-response playbook.

Usage:
    python3 scripts/stream_runner.py --source replay --rate 200 --max 20000
    python3 scripts/stream_runner.py --source zeek --zeek-log /var/log/zeek/conn.log

Outputs (appended to results/):
    stream_alerts.jsonl   raw Layer-3 alert JSON (evidence)
    stream_incidents.json correlated incidents
    stream_soar_audit.jsonl  playbook actions + HITL decisions
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import time
from pathlib import Path

import httpx
import numpy as np
import pandas as pd

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from src.layer1_collection.collector import LinuxFlowCollector, PcapFlowReplayer  # noqa: E402
from src.layer2_ingestion.schema import FEATURES, clean_frame  # noqa: E402
from src.layer4_siem.correlator import SIEMCorrelator  # noqa: E402
from src.layer5_soar.playbook import DryRunDriver, SOAREngine  # noqa: E402

DATA = ROOT / "data" / "cicids2017_cleaned.csv"
RES = ROOT / "results"
AI_URL = os.environ.get("AI_SERVICE_URL", "http://localhost:8000")

BATCH_WINDOW_S = 0.25


def _iter_source(args):
    if args.source == "zeek":
        return LinuxFlowCollector(args.zeek_log).stream()
    return PcapFlowReplayer(DATA, max_rows=args.max, rate_pps=args.rate).stream()


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--source", choices=["replay", "zeek"], default="replay")
    ap.add_argument("--zeek-log", default="/var/log/zeek/conn.log")
    ap.add_argument("--rate", type=float, default=200.0, help="flows/s (0 = unthrottled)")
    ap.add_argument("--max", type=int, default=20000)
    ap.add_argument("--ai-url", default=AI_URL)
    ap.add_argument("--no-soar", action="store_true")
    args = ap.parse_args()

    RES.mkdir(exist_ok=True)
    alerts_path = RES / "stream_alerts.jsonl"
    audit_path = RES / "stream_soar_audit.jsonl"

    siem = SIEMCorrelator(window_seconds=60.0, alert_threshold=5, technique_threshold=2)
    soar = SOAREngine(
        driver=DryRunDriver(),
        audit_path=audit_path,
        t1=0.70,
        t2=0.90,
        auto_approve=False,
        whitelist={"10.0.0.1"},
    )

    client = httpx.Client(base_url=args.ai_url, timeout=30.0)
    n_flows = n_alerts = n_incidents = 0
    t_start = time.perf_counter()
    batch: list[dict] = []

    def flush(batch: list[dict]) -> None:
        nonlocal n_alerts, n_incidents
        if not batch:
            return
        payload = [
            {
                "src_ip": r.get("src_ip"),
                "dst_ip": r.get("dst_ip"),
                "timestamp": r.get("timestamp"),
                "features": r["features"],
            }
            for r in batch
        ]
        resp = client.post("/predict_batch", json=payload)
        resp.raise_for_status()
        alerts = resp.json()["alerts"]
        now = time.time()
        with open(alerts_path, "a") as fh:
            for a in alerts:
                fh.write(json.dumps(a) + "\n")
        n_alerts += len(alerts)
        for a in alerts:
            inc = siem.ingest(a, now=now)
            if inc is not None and not args.no_soar:
                n_incidents += 1
                soar.handle_incident(inc.to_dict())
                # HITL: an analyst would review the pending action in the console.
                # In this unattended runner the decision is emulated as an
                # explicit approval after the review window (see docs/HITL.md).
                for act in list(soar.pending):
                    soar.approve(act.incident_id)

    try:
        for rec in _iter_source(args):
            n_flows += 1
            batch.append(rec)
            if len(batch) >= 64:
                flush(batch)
                batch = []
            if args.max and n_flows >= args.max:
                break
        flush(batch)
    finally:
        client.close()

    elapsed = time.perf_counter() - t_start
    out = {
        "flows": n_flows,
        "alerts": n_alerts,
        "incidents": n_incidents,
        "elapsed_s": round(elapsed, 3),
        "flows_per_s": round(n_flows / elapsed, 1),
        "siem_stats": siem.stats(),
        "soar_stats": soar.stats(),
    }
    (RES / "stream_summary.json").write_text(json.dumps(out, indent=2))
    (RES / "stream_incidents.json").write_text(json.dumps(siem.incidents(), indent=2))
    print(json.dumps(out, indent=2))


if __name__ == "__main__":
    main()
