"""Layer-3 latency / throughput benchmark.

Produces results/latency_bench.json with:
  * pure scoring latency (no XAI)        -- p50 / p95 / p99 ms per flow
  * full alert latency (score + XAI + MITRE) -- p50 / p95 / p99 ms per flow
  * batch throughput (flows/s) with and without XAI
  * end-to-end stream throughput over N flows

Run:  python3 scripts/benchmark_latency.py
"""
from __future__ import annotations

import json
import sys
import time
from pathlib import Path

import numpy as np
import pandas as pd

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from src.layer2_ingestion.schema import FEATURES  # noqa: E402
from src.layer3_ai.app import _get_model, _occlusion_batch, _vector  # noqa: E402

CSV = ROOT / "data" / "cicids2017_cleaned.csv"
OUT = ROOT / "results" / "latency_bench.json"


def sample_flows(n: int = 2000, seed: int = 7) -> np.ndarray:
    """Sample real flows (mix of normal + attack) from the CICIDS2017 CSV."""
    rng = np.random.default_rng(seed)
    rows = []
    # stream the file and reservoir-sample so rare attack classes are represented
    for chunk in pd.read_csv(CSV, chunksize=200_000):
        chunk = chunk[FEATURES].apply(pd.to_numeric, errors="coerce")
        chunk = chunk.replace([np.inf, -np.inf], np.nan).dropna()
        if len(chunk) == 0:
            continue
        take = chunk.sample(n=min(len(chunk), n - len(rows)), random_state=int(rng.integers(1 << 30)))
        rows.append(take)
        if sum(len(r) for r in rows) >= n:
            break
    df = pd.concat(rows).head(n)
    X = df[FEATURES].to_numpy(dtype=np.float32)
    return X


def pct(a: list[float]) -> dict:
    a = np.asarray(a)
    return {
        "p50": round(float(np.percentile(a, 50)), 4),
        "p95": round(float(np.percentile(a, 95)), 4),
        "p99": round(float(np.percentile(a, 99)), 4),
        "mean": round(float(a.mean()), 4),
    }


def main() -> None:
    model = _get_model()
    X = sample_flows(2000)
    print(f"benchmark flows: {X.shape}")

    # ---- 1. pure scoring, single flow (simulates per-flow API call w/o XAI)
    lat_score = []
    for i in range(min(500, len(X))):
        x = X[i]
        t0 = time.perf_counter()
        model.predict_proba(x.reshape(1, -1))
        lat_score.append((time.perf_counter() - t0) * 1000)

    # ---- 2. full alert: score + occlusion XAI + MITRE
    from src.layer3_ai.app import _mitre_map  # noqa: E402

    lat_full = []
    for i in range(min(200, len(X))):
        x = X[i]
        t0 = time.perf_counter()
        s = float(model.predict_proba(x.reshape(1, -1))[0, 1])
        top = _occlusion_batch(model, x.reshape(1, -1), np.array([s]), top_k=6)[0]
        feats = {f: float(v) for f, v in zip(FEATURES, x)}
        _mitre_map(feats, top)
        lat_full.append((time.perf_counter() - t0) * 1000)

    # ---- 3. batch throughput (no XAI)
    t0 = time.perf_counter()
    model.predict_proba(X)
    t_batch = time.perf_counter() - t0

    # ---- 4. batch throughput with XAI (alert generation)
    t0 = time.perf_counter()
    scores = model.predict_proba(X)[:, 1]
    _occlusion_batch(model, X, scores, top_k=6)
    t_batch_xai = time.perf_counter() - t0

    # ---- 5. end-to-end pipeline stream (L1 replay -> L2 clean -> L3 score)
    from src.layer2_ingestion.schema import clean_frame  # noqa: E402

    df = pd.DataFrame(X, columns=FEATURES)
    t0 = time.perf_counter()
    cleaned = clean_frame(df.copy())
    arr = cleaned[FEATURES].to_numpy(dtype=np.float32)
    sc = model.predict_proba(arr)[:, 1]
    t_e2e = time.perf_counter() - t0

    out = {
        "n_flows_benchmarked": int(len(X)),
        "single_flow_scoring_ms": pct(lat_score),
        "single_flow_full_alert_ms": pct(lat_full),
        "batch_scoring_throughput_flows_s": round(len(X) / t_batch),
        "batch_scoring_ms_per_flow": round(t_batch / len(X) * 1000, 4),
        "batch_alert_throughput_flows_s": round(len(X) / t_batch_xai),
        "batch_alert_ms_per_flow": round(t_batch_xai / len(X) * 1000, 4),
        "e2e_stream_throughput_flows_s": round(len(X) / t_e2e),
        "e2e_stream_ms_per_flow": round(t_e2e / len(X) * 1000, 4),
        "hardware": "Apple Silicon (arm64), Python 3.14, numpy %s, pandas %s, scikit-learn %s"
        % (np.__version__, pd.__version__, __import__("sklearn").__version__),
        "note": "XAI uses batched occlusion (52 cached-shape variants per flow in one predict_proba call).",
    }
    OUT.write_text(json.dumps(out, indent=2))
    print(json.dumps(out, indent=2))


if __name__ == "__main__":
    main()
