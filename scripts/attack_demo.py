#!/usr/bin/env python3
"""
Simulasi serangan terminal — AI-IDS 5 Layer.

Mengirim serangkaian flow serangan (dan pembanding benign) ke API yang
sudah terdeploy, lalu menampilkan hasil deteksi per langkah:

  1. Port Scanning  (T1046)
  2. Brute Force    (T1110)
  3. DoS/DDoS       (T1498)
  4. Web Attacks    (T1190)
  5. Bots           (T1498)

Pemakaian:
  python3 scripts/attack_demo.py                     # pakai dataset lokal
  python3 scripts/attack_demo.py --base-url https://tugas4.wiskaton.id
"""
from __future__ import annotations

import json
import ssl
import sys
import time
import urllib.request
from pathlib import Path

import pandas as pd

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from src.layer2_ingestion.schema import FEATURES  # noqa: E402

BASE = "https://tugas4.wiskaton.id"
DATA = ROOT / "data" / "cicids2017_cleaned.csv"

# (label serangan di dataset, jumlah flow yang dikirim)
ATTACKS = [
    ("Port Scanning", 3),
    ("Brute Force", 3),
    ("DoS", 3),
    ("Web Attacks", 3),
    ("Bots", 3),
]


def _ssl_ctx() -> ssl.SSLContext:
    ctx = ssl.create_default_context()
    try:
        import certifi
        ctx.load_verify_locations(certifi.where())
    except ImportError:
        pass  # fallback: default store
    return ctx


def post(path: str, payload: dict) -> dict:
    req = urllib.request.Request(
        BASE + path,
        data=json.dumps(payload).encode(),
        headers={"Content-Type": "application/json", "User-Agent": "ai-ids-demo/1.0"},
    )
    return json.load(urllib.request.urlopen(req, timeout=30, context=_ssl_ctx()))


def main() -> None:
    df = pd.read_csv(DATA)
    print("=" * 70)
    print("SIMULASI SERANGAN — AI-IDS 5 Layer")
    print(f"Target API : {BASE}")
    print(f"Dataset    : CICIDS2017 ({len(df):,} baris)")
    print("=" * 70)

    total_alert = 0
    for label, n in ATTACKS:
        sub = df[df["Attack Type"] == label]
        if sub.empty:
            print(f"\n[{label}] tidak ada di dataset, dilewati")
            continue
        print(f"\n--- {label} ({n} flow) ---")
        for i, (_, row) in enumerate(sub.sample(n=min(n, len(sub)), random_state=42).iterrows()):
            feats = {f: float(row[f]) for f in FEATURES}
            r = post("/predict", {"features": feats, "src_ip": f"203.0.113.{i+10}"})
            sev = r["severity"]
            mitre = r["mitre"]["technique_id"]
            print(f"  flow {i+1}: score={r['threat_score']:.4f}  severity={sev:8s}  mitre={mitre}  latency={r['inference_latency_ms']:.1f}ms")
        total_alert += 1

    # pembanding: traffic normal
    print("\n--- Pembanding: traffic normal (BENIGN) ---")
    benign = df[df["Attack Type"] == "Normal Traffic"].sample(3, random_state=42)
    for i, (_, row) in enumerate(benign.iterrows()):
        feats = {f: float(row[f]) for f in FEATURES}
        r = post("/predict", {"features": feats, "src_ip": f"10.0.0.{i+10}"})
        print(f"  flow {i+1}: score={r['threat_score']:.4f}  severity={r['severity']}")

    print("\n" + "=" * 70)
    print("Selesai. Statistik inferensi:")
    s = json.load(urllib.request.urlopen(urllib.request.Request(BASE + "/stats", headers={"User-Agent": "ai-ids-demo/1.0"}), context=_ssl_ctx()))
    print(f"  total request : {s['n_requests']}")
    print(f"  latensi p50   : {s['latency_ms']['p50']:.1f} ms")
    print(f"  latensi p95   : {s['latency_ms']['p95']:.1f} ms")
    print(f"  latensi p99   : {s['latency_ms']['p99']:.1f} ms")


if __name__ == "__main__":
    main()
