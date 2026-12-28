#!/usr/bin/env python3
"""
Layer 4 - SIEM correlation service (standalone container).

Tails a JSONL spool of Layer-3 alerts (results/stream_alerts.jsonl) and runs
the rolling-window correlation rules from ``SIEMCorrelator``. Newly fired
incidents are appended to results/stream_incidents.json and logged to stdout
so a SIEM dashboard / Logstash shipper can pick them up.

This is the "Elastic/Wazuh-style" correlation component: it can be replaced by
Logstash + Elasticsearch + Kibana without touching the other layers, because
the contract between Layer 3 and Layer 4 is the JSON alert schema.
"""
from __future__ import annotations

import json
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from src.layer4_siem.correlator import SIEMCorrelator  # noqa: E402

RES = ROOT / "results"
SPOOL = RES / "stream_alerts.jsonl"
OUT = RES / "stream_incidents.json"


def main() -> None:
    RES.mkdir(exist_ok=True)
    SPOOL.touch(exist_ok=True)
    siem = SIEMCorrelator(window_seconds=60.0, alert_threshold=5, technique_threshold=2)
    seen = 0
    print(f"[layer4-siem] tailing {SPOOL}", flush=True)

    while True:
        lines = SPOOL.read_text().splitlines()
        new = lines[seen:]
        seen = len(lines)
        for line in new:
            if not line.strip():
                continue
            try:
                alert = json.loads(line)
            except json.JSONDecodeError:
                continue
            inc = siem.ingest(alert)
            if inc is not None:
                print("[layer4-siem] INCIDENT " + json.dumps(inc.to_dict()), flush=True)
        if new:
            OUT.write_text(json.dumps(siem.incidents(), indent=2))
        time.sleep(1.0)


if __name__ == "__main__":
    main()
