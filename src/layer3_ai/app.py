"""
Layer 3 - AI Inference Engine (FastAPI).

Endpoints:
  GET  /health          -> service liveness + model metadata
  POST /predict         -> score one flow (JSON) ; returns threat score + XAI + MITRE
  POST /predict_batch   -> score a batch of flows
  GET  /stats           -> rolling request / latency statistics

The service loads artifacts/model.pkl (HistGradientBoosting + threshold +
feature names). It performs:
  * feature validation & sanitisation,
  * threat-score inference,
  * local explainability via occlusion attribution (feature contribution),
  * MITRE ATT&CK technique mapping driven by the dominant features + port,
  * alert construction in the canonical JSON schema consumed by Layer 4.
"""
from __future__ import annotations

import json
import os
import sys
import time
from collections import deque
from pathlib import Path
from typing import Any

import numpy as np
from fastapi import FastAPI, HTTPException, Response
from fastapi.responses import HTMLResponse
from pydantic import BaseModel, Field

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from src.layer2_ingestion.schema import FEATURES, SHORT_NAMES  # noqa: E402

MODEL_PATH = Path(os.environ.get("AI_MODEL_PATH", ROOT / "artifacts" / "model.pkl"))

app = FastAPI(title="AI-IDS Layer 3 Inference Engine", version="1.0.0")

_state: dict[str, Any] = {
    "model": None,
    "threshold": 0.5,
    "loaded_at": None,
    "n_requests": 0,
    "latencies_ms": deque(maxlen=5000),
    "scores": deque(maxlen=5000),
}


class Flow(BaseModel):
    features: dict[str, float] = Field(..., description="52 CICIDS2017 flow features")
    src_ip: str | None = Field(None, description="source IP (for correlation/blocking)")
    dst_ip: str | None = None
    timestamp: str | None = None


def load_model() -> None:
    import joblib

    if not MODEL_PATH.exists():
        raise RuntimeError(f"model not found at {MODEL_PATH}; run scripts/train_model.py first")
    bundle = joblib.load(MODEL_PATH)
    _state["model"] = bundle["model"]
    _state["threshold"] = float(bundle.get("threshold", 0.5))
    _state["loaded_at"] = time.time()


def _get_model():
    """Lazy-load so the module is importable (tests, batch scripts) without a model."""
    if _state["model"] is None:
        load_model()
    return _state["model"]

@app.on_event("startup")
def _startup() -> None:
    load_model()


# --------------------------------------------------------------------- helpers
def _vector(features: dict[str, float]) -> np.ndarray:
    missing = [f for f in FEATURES if f not in features]
    if missing:
        raise HTTPException(status_code=422, detail=f"missing features: {missing[:5]}...")
    x = np.array([float(features[f]) for f in FEATURES], dtype=np.float32)
    x[~np.isfinite(x)] = 0.0
    return x


def _occlusion_batch(model, X: np.ndarray, base_scores: np.ndarray, top_k: int = 6) -> list[list[dict]]:
    """Local per-feature attribution via occlusion, evaluated in ONE batched call.

    For every flow we build the 52 occluded variants (feature j set to 0) and
    score them all in a single ``predict_proba`` call: O(n_flows * 52) rows but
    only one vectorised tree traversal, which keeps the explainability overhead
    at ~1-2 ms per flow instead of ~150 ms (sequential loop).
    """
    n, d = X.shape
    # rows ordered flow-major: [f0_j0, f0_j1, ..., f0_j51, f1_j0, ...]
    occ = np.repeat(X, d, axis=0)
    idx = np.tile(np.arange(d), n)
    occ[np.arange(n * d), idx] = 0.0
    occ_scores = model.predict_proba(occ)[:, 1].reshape(n, d)
    deltas = base_scores[:, None] - occ_scores  # positive => feature pushed score up
    out_all = []
    for i in range(n):
        order = np.argsort(-np.abs(deltas[i]))[:top_k]
        out_all.append(
            [
                {
                    "feature": FEATURES[j],
                    "short": SHORT_NAMES.get(FEATURES[j], FEATURES[j]),
                    "value": float(X[i, j]),
                    "contribution": round(float(deltas[i, j]), 4),
                }
                for j in order
            ]
        )
    return out_all


def _occlusion(model, x: np.ndarray, base_score: float, top_k: int = 6) -> list[dict]:
    """Per-feature contribution via occlusion (replace feature with 0)."""
    return _occlusion_batch(model, x.reshape(1, -1), np.array([base_score]), top_k=top_k)[0]


# MITRE ATT&CK mapping: heuristic driven by dominant features / dst port.
MITRE_RULES = [
    ({"dst_port": {80, 443, 8080}, "psh_flag": ">0"}, "T1190", "Exploit Public-Facing Application", "Web Attacks"),
    ({"dst_port": {22, 21, 23, 3389, 445}, "fwd_packets": ">3"}, "T1110", "Brute Force", "Brute Force"),
    ({"flow_packets_s": "high", "fwd_packets": ">5"}, "T1498", "Network Denial of Service", "DoS/DDoS"),
    ({"dst_port": "scan", "fwd_packets": "small"}, "T1046", "Network Service Discovery", "Port Scanning"),
    ({"flow_iat_mean": "low", "init_win_bwd": "=0"}, "T1071", "Application Layer Protocol (Botnet C2)", "Bots"),
]


def _mitre_map(features: dict[str, float], top: list[dict]) -> dict:
    dst_port = int(features.get("Destination Port", 0) or 0)
    fwd_packets = float(features.get("Total Fwd Packets", 0) or 0)
    flow_pkts = float(features.get("Flow Packets/s", 0) or 0)
    flow_iat = float(features.get("Flow IAT Mean", 0) or 0)

    if dst_port in (80, 443, 8080):
        return {"technique_id": "T1190", "technique": "Exploit Public-Facing Application",
                "tactic": "Initial Access", "family": "Web Attacks"}
    if dst_port in (22, 21, 23, 3389, 445) and fwd_packets > 3:
        return {"technique_id": "T1110", "technique": "Brute Force", "tactic": "Credential Access",
                "family": "Brute Force"}
    if flow_pkts > 500 or fwd_packets > 10:
        return {"technique_id": "T1498", "technique": "Network Denial of Service",
                "tactic": "Impact", "family": "DoS/DDoS"}
    if dst_port in (0, 1) or fwd_packets <= 2:
        return {"technique_id": "T1046", "technique": "Network Service Discovery",
                "tactic": "Discovery", "family": "Port Scanning"}
    if flow_iat > 0 and flow_iat < 1000:
        return {"technique_id": "T1071", "technique": "Application Layer Protocol",
                "tactic": "Command and Control", "family": "Bots"}
    return {"technique_id": "T1071", "technique": "Application Layer Protocol",
            "tactic": "Command and Control", "family": "Anomaly"}


def _alert(flow: Flow, score: float, top: list[dict], mitre: dict, latency_ms: float) -> dict:
    return {
        "schema_version": "1.0",
        "alert_id": f"AIIDS-{int(time.time() * 1000)}-{_state['n_requests']}",
        "timestamp": flow.timestamp or time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "threat_score": round(score, 4),
        "severity": "critical" if score >= 0.9 else "high" if score >= 0.7 else "medium",
        "src_ip": flow.src_ip,
        "dst_ip": flow.dst_ip,
        "mitre": mitre,
        "xai": {"method": "occlusion", "top_features": top},
        "inference_latency_ms": round(latency_ms, 3),
    }


# ------------------------------------------------------------------- endpoints
@app.get("/", include_in_schema=False)
def index() -> HTMLResponse:
    rows = "".join(
        f"<tr><td><code>{m} {p}</code></td><td>{d}</td></tr>"
        for p, m, d in [
            ("/health", "GET", "Status service dan model"),
            ("/stats", "GET", "Statistik inferensi (latensi p50/p95/p99)"),
            ("/predict", "POST", "Prediksi satu flow (52 fitur CICIDS2017)"),
            ("/predict_batch", "POST", "Prediksi banyak flow sekaligus"),
        ]
    )
    return HTMLResponse(f"""<!doctype html>
<html lang="id"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>AI-IDS Layer 3 Inference Engine</title>
<style>
body{{font-family:ui-monospace,Menlo,Consolas,monospace;max-width:760px;margin:3rem auto;padding:0 1rem;color:#e6e6e6;background:#111}}
h1{{font-size:1.2rem}} code{{background:#222;padding:.1rem .35rem;border-radius:4px}}
table{{border-collapse:collapse;width:100%;margin:1rem 0}} td{{padding:.4rem .6rem;border-bottom:1px solid #333;vertical-align:top}}
a{{color:#6cf}}
</style></head><body>
<h1>AI-IDS Layer 3 Inference Engine</h1>
<p>API deteksi intrusi berbasis machine learning (CICIDS2017, HistGradientBoosting).</p>
<h2>Anggota Kelompok</h2>
<ul>
<li>Beni Nurfauzi</li>
<li>Gilang Pratami</li>
<li>M. Ricky Perdana</li>
</ul>
<h2>Endpoint</h2>
<table>{rows}</table>
<h2>Contoh Uji</h2>
<pre>curl {''}https://tugas4.wiskaton.id/health

curl -X POST https://tugas4.wiskaton.id/predict \\
  -H "Content-Type: application/json" \\
  -d '{{"features":{{"Destination Port":443,"Flow Duration":5000000,
        "Total Fwd Packets":10,"Flow Packets/s":2000.0,
        "Flow IAT Mean":500000.0}}}}'</pre>
</body></html>""")


@app.get("/health")
def health() -> dict:
    return {
        "status": "ok",
        "model_loaded": _state["model"] is not None,
        "model": "HistGradientBoostingClassifier",
        "n_features": len(FEATURES),
        "threshold": _state["threshold"],
        "loaded_at": _state["loaded_at"],
    }


@app.get("/stats")
def stats() -> dict:
    lat = list(_state["latencies_ms"])
    sc = list(_state["scores"])
    return {
        "n_requests": _state["n_requests"],
        "latency_ms": {
            "p50": round(float(np.percentile(lat, 50)), 4) if lat else None,
            "p95": round(float(np.percentile(lat, 95)), 4) if lat else None,
            "p99": round(float(np.percentile(lat, 99)), 4) if lat else None,
        },
        "score_mean": round(float(np.mean(sc)), 4) if sc else None,
    }


@app.post("/predict")
def predict(flow: Flow) -> dict:
    t0 = time.perf_counter()
    x = _vector(flow.features)
    model = _get_model()
    score = float(model.predict_proba(x.reshape(1, -1))[0, 1])
    top = _occlusion(model, x, score)
    mitre = _mitre_map(flow.features, top)
    latency_ms = (time.perf_counter() - t0) * 1000
    _state["n_requests"] += 1
    _state["latencies_ms"].append(latency_ms)
    _state["scores"].append(score)
    return _alert(flow, score, top, mitre, latency_ms)


@app.post("/predict_batch")
def predict_batch(flows: list[Flow]) -> dict:
    t0 = time.perf_counter()
    model = _get_model()
    X = np.stack([_vector(f.features) for f in flows])
    scores = model.predict_proba(X)[:, 1]
    tops = _occlusion_batch(model, X, scores, top_k=4)
    out = []
    for f, s, top in zip(flows, scores, tops):
        out.append(_alert(f, float(s), top, _mitre_map(f.features, top), 0.0))
    total_ms = (time.perf_counter() - t0) * 1000
    _state["n_requests"] += len(flows)
    return {"count": len(out), "total_ms": round(total_ms, 2), "alerts": out}
