#!/usr/bin/env python3
"""
Layer 1 attack simulation (Red-Teaming stage).

Generates a timed, multi-stage attack scenario from real CICIDS2017 attack
flows, injected into a benign background stream, so that the full 5-layer
pipeline can be exercised with measurable MTTD / MTTR:

  t=0..2s    : benign background traffic
  t=2..4s    : Port Scan burst from 203.0.113.10   (T1046)
  t=4..6s    : Brute Force burst from 203.0.113.20 (T1110)
  t=6..8s    : DoS/DDoS burst from 203.0.113.30    (T1498)
  t=8..10s   : Web Attack burst from 203.0.113.40  (T1190)

Each attack family has a known injection timestamp, allowing exact MTTD
measurement (first alert time - first malicious flow time) and MTTR
(containment action time - incident time).

Output: results/sim_events.jsonl  (one JSON per flow with ground truth)
"""
from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path

import pandas as pd

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from src.layer2_ingestion.schema import FEATURES, LABEL_COL, NORMAL_LABEL, clean_frame  # noqa: E402

DATA = ROOT / "data" / "cicids2017_cleaned.csv"

SCENARIO = [
    # (offset_s, attack label, attacker ip, n_flows)
    (2.0, "Port Scanning", "203.0.113.10", 30),
    (4.0, "Brute Force", "203.0.113.20", 30),
    (6.0, "DoS", "203.0.113.30", 30),
    (8.0, "Web Attacks", "203.0.113.40", 20),
]


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default=str(ROOT / "results" / "sim_events.jsonl"))
    ap.add_argument("--background-per-sec", type=int, default=200)
    args = ap.parse_args()

    df = pd.read_csv(DATA, usecols=FEATURES + [LABEL_COL])
    df = clean_frame(df)
    benign = df[df[LABEL_COL] == NORMAL_LABEL].sample(3000, random_state=11)
    attacks = {lbl: df[df[LABEL_COL] == lbl] for _, lbl, _, _ in SCENARIO}

    out = Path(args.out)
    out.parent.mkdir(exist_ok=True)
    fh = open(out, "w")

    t_start = time.time()
    events = []
    # background
    for i, (_, row) in enumerate(benign.iterrows()):
        events.append({
            "t": t_start + i / args.background_per_sec,
            "src_ip": f"10.0.{i % 50}.{i % 200}",
            "dst_ip": "10.1.0.1",
            "features": row[FEATURES].to_dict(),
            "label": NORMAL_LABEL,
            "is_attack": False,
        })
    # attacks
    for offset, lbl, ip, n in SCENARIO:
        pool = attacks[lbl]
        if len(pool) < n:
            pool = pool.sample(n, replace=True, random_state=3)
        else:
            pool = pool.sample(n, random_state=3)
        for j, (_, row) in enumerate(pool.iterrows()):
            events.append({
                "t": t_start + offset + j * 0.02,
                "src_ip": ip,
                "dst_ip": "10.1.0.1",
                "features": row[FEATURES].to_dict(),
                "label": lbl,
                "is_attack": True,
            })

    events.sort(key=lambda e: e["t"])
    for e in events:
        fh.write(json.dumps(e) + "\n")
    fh.close()
    print(f"wrote {len(events)} events to {out}")
    print("scenario:", SCENARIO)


if __name__ == "__main__":
    main()
