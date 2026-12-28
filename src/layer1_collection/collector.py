"""
Layer 1 - Data Collection.

Two collectors are provided to reflect the two deployment modes described in the
guide:

  1. PcapFlowReplayer  - replays the CICIDS2017 flow-feature CSV record-by-record
                         as a synthetic NetFlow/Zeek-conn stream (lab/offline mode).
  2. LinuxFlowCollector - thin wrapper around a real packet capture (Zeek conn.log
                         or tshark) for production deployment; emits the same
                         canonical JSON record.

Both emit canonical flow records:
  {"timestamp","src_ip","dst_ip","dst_port","features":{...}}
"""
from __future__ import annotations

import csv
import datetime as dt
import json
import os
import sys
import time
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from src.layer2_ingestion.schema import FEATURES, LABEL_COL  # noqa: E402


def _synthetic_ip(seed: int, prefix: str = "10.0") -> str:
    """Deterministic pseudo-IP for the lab replay (no real hosts are contacted)."""
    h = (seed * 2654435761) & 0xFFFFFFFF
    return f"{prefix}.{(h >> 16) & 0xFF}.{(h >> 8) & 0xFF}.{h & 0xFF}"


class PcapFlowReplayer:
    """Replay CICIDS2017 flow records as a streaming NetFlow-like source."""

    def __init__(self, csv_path: str | Path, max_rows: int | None = None, rate_pps: float = 0.0):
        self.csv_path = Path(csv_path)
        self.max_rows = max_rows
        self.rate_pps = rate_pps  # 0 = as fast as possible

    #: Small pool of synthetic source IPs so that correlation rules in Layer 4
    #: can actually fire (a per-flow unique IP would never correlate).
    SRC_POOL = [f"10.99.0.{i}" for i in range(1, 9)]
    DST_POOL = [f"10.1.0.{i}" for i in (5, 10, 20, 30)]

    def stream(self):
        with open(self.csv_path, newline="") as fh:
            reader = csv.DictReader(fh)
            for i, row in enumerate(reader):
                if self.max_rows is not None and i >= self.max_rows:
                    break
                feats = {f: row.get(f, 0.0) for f in FEATURES}
                label = row.get(LABEL_COL, "Normal Traffic")
                rec = {
                    "timestamp": dt.datetime.now(dt.timezone.utc).isoformat(),
                    # deterministic pool: attacker-like groups of consecutive
                    # flows come from the same source (mimics a host scan/burst)
                    "src_ip": self.SRC_POOL[(i // 25) % len(self.SRC_POOL)],
                    "dst_ip": self.DST_POOL[i % len(self.DST_POOL)],
                    "dst_port": row.get("Destination Port"),
                    "features": feats,
                    "label": label,  # ground truth kept only for evaluation (FPR/recall)
                }
                if self.rate_pps:
                    time.sleep(1.0 / self.rate_pps)
                yield rec


class LinuxFlowCollector:
    """Production hook: tails a Zeek conn.log (JSON) and normalises each record.

    Kept intentionally small; the field mapping follows the official Zeek
    conn.log field names onto the CICIDS2017 feature space.
    """

    ZEEK_MAP = {
        "flow_duration": "Flow Duration",
        "orig_pkts": "Total Fwd Packets",
        "resp_pkts": "Total Backward Packets",
        "orig_bytes": "Total Length of Fwd Packets",
        "resp_bytes": "Subflow Fwd Bytes",
    }

    def __init__(self, conn_log: str | Path):
        self.conn_log = Path(conn_log)

    def stream(self):
        try:
            import tailer  # type: ignore
        except ImportError:
            tailer = None
        if tailer is not None:
            for line in tailer.follow(open(self.conn_log)):
                yield from self._parse(line)
        else:
            with open(self.conn_log) as fh:
                fh.seek(0, os.SEEK_END)
                for line in fh:
                    yield from self._parse(line)

    def _parse(self, line: str):
        try:
            d = json.loads(line)
        except Exception:  # noqa: BLE001
            return
        if "features" in d:
            yield d
            return
        feats = {f: 0.0 for f in FEATURES}
        for zeek_field, target in self.ZEEK_MAP.items():
            if zeek_field in d:
                feats[target] = float(d[zeek_field] or 0)
        yield {
            "timestamp": dt.datetime.now(dt.timezone.utc).isoformat(),
            "src_ip": d.get("id.orig_h"),
            "dst_ip": d.get("id.resp_h"),
            "dst_port": d.get("id.resp_p"),
            "features": feats,
        }


if __name__ == "__main__":
    import argparse

    ap = argparse.ArgumentParser(description="Layer 1 flow collector / replayer")
    ap.add_argument("--csv", default=str(ROOT / "data" / "cicids2017_cleaned.csv"))
    ap.add_argument("--max", type=int, default=10)
    ap.add_argument("--rate", type=float, default=0.0)
    args = ap.parse_args()
    rep = PcapFlowReplayer(args.csv, max_rows=args.max, rate_pps=args.rate)
    for rec in rep.stream():
        print(json.dumps(rec)[:300])
