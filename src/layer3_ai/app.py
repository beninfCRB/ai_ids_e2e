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
@app.get("/demo_flows", include_in_schema=False)
def demo_flows() -> dict:
    """Real dataset flows for the web terminal demo."""
    p = Path(__file__).resolve().parent / "demo_flows.json"
    return json.loads(p.read_text())

@app.get("/scenarios", include_in_schema=False)
def scenarios() -> list[dict]:
    """Test scenario metadata for the sidebar."""
    p = Path(__file__).resolve().parent / "scenarios.json"
    return json.loads(p.read_text())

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
body{{font-family:ui-monospace,Menlo,Consolas,monospace;max-width:1100px;margin:2rem auto;padding:0 1rem;color:#e6e6e6;background:#111}}
#layout{{display:flex;gap:1.5rem;align-items:flex-start}}
#sidebar{{width:300px;flex-shrink:0;background:#161616;border:1px solid #333;border-radius:6px;padding:.8rem;max-height:80vh;overflow-y:auto;position:sticky;top:2rem}}
#main{{flex:1;min-width:0}}
h1{{font-size:1.2rem}} code{{background:#222;padding:.1rem .35rem;border-radius:4px}}
table{{border-collapse:collapse;width:100%;margin:1rem 0}} td{{padding:.4rem .6rem;border-bottom:1px solid #333;vertical-align:top}}
a{{color:#6cf}}
.scn{{border-bottom:1px solid #2a2a2a}}
.scn-head{{display:flex;justify-content:space-between;align-items:center;padding:.45rem .2rem;cursor:pointer;user-select:none}}
.scn-head:hover{{background:#1f1f1f}}
.scn-head .num{{color:#6cf;font-size:.78rem;margin-right:.5rem}}
.scn-head .arrow{{color:#888;font-size:.7rem;transition:transform .15s}}
.scn.open .scn-head .arrow{{transform:rotate(90deg)}}
.scn-body{{display:none;padding:.2rem .2rem .6rem .2rem;font-size:.78rem;color:#bbb}}
.scn.open .scn-body{{display:block}}
.scn-body pre{{background:#000;border:1px solid #2a2a2a;border-radius:4px;padding:.5rem;overflow-x:auto;font-size:.7rem;color:#9c9;margin:.4rem 0;white-space:pre-wrap;word-break:break-all}}
#term{{background:#000;border:1px solid #333;border-radius:6px;padding:.8rem;height:340px;overflow-y:auto;font-size:.85rem;line-height:1.5;white-space:pre-wrap;word-break:break-all}}
#cmd{{width:100%;box-sizing:border-box;background:#000;color:#6f6;border:1px solid #333;border-radius:6px;padding:.6rem;font-family:inherit;font-size:.85rem}}
.btn{{background:#222;color:#e6e6e6;border:1px solid #444;border-radius:4px;padding:.3rem .6rem;margin:.15rem;cursor:pointer;font-family:inherit;font-size:.78rem}}
.btn:hover{{background:#333}}
.out-ok{{color:#6f6}} .out-warn{{color:#fc6}} .out-err{{color:#f66}} .out-dim{{color:#888}}
</style></head><body>
<div id="layout">
<aside id="sidebar">
<h1 style="font-size:.95rem;margin:.2rem 0 .6rem">Skenario Pengujian</h1>
<div id="scn-list"><span class="out-dim">memuat...</span></div>
</aside>
<div id="main">
<h1>AI-IDS Layer 3 Inference Engine</h1>
<p>API deteksi intrusi berbasis machine learning (CICIDS2017, HistGradientBoosting).</p>
<h2>Anggota Kelompok</h2>
<ul>
<li>Beni Nurfauzi</li>
<li>Gilang Pratami</li>
<li>M. Ricky Perdana</li>
</ul>
<h2>Terminal Simulasi</h2>
<p class="out-dim">Klik tombol untuk menjalankan perintah, atau ketik sendiri di bawah. Perintah: <code>help</code>, <code>health</code>, <code>stats</code>, <code>benign</code>, <code>attack &lt;keluarga&gt;</code> (port_scanning|brute_force|dos|web_attacks|bots), <code>all</code>, <code>clear</code>.</p>
<div id="term"></div>
<input id="cmd" placeholder="ketik perintah... (help)" autocomplete="off">
<div style="margin:.5rem 0">
<button class="btn" onclick="run('health')">health</button>
<button class="btn" onclick="run('stats')">stats</button>
<button class="btn" onclick="run('benign')">benign</button>
<button class="btn" onclick="run('attack port_scanning')">port_scanning</button>
<button class="btn" onclick="run('attack brute_force')">brute_force</button>
<button class="btn" onclick="run('attack dos')">dos</button>
<button class="btn" onclick="run('attack web_attacks')">web_attacks</button>
<button class="btn" onclick="run('attack bots')">bots</button>
<button class="btn" onclick="run('all')">all</button>
<button class="btn" onclick="run('clear')">clear</button>
</div>
<h2>Endpoint</h2>
<table>{rows}</table>
</div>
</div>
<script>
const term = document.getElementById('term');
const cmd = document.getElementById('cmd');
let FLOWS = null;
function print(text, cls) {{
  const d = document.createElement('div');
  if (cls) d.className = cls;
  d.textContent = text;
  term.appendChild(d);
  term.scrollTop = term.scrollHeight;
}}
function printJSON(obj) {{
  print(JSON.stringify(obj, null, 2), 'out-ok');
}}
async function api(path, opts) {{
  const t0 = performance.now();
  const r = await fetch(path, opts);
  const j = await r.json();
  return {{status: r.status, body: j, ms: Math.round(performance.now() - t0)}};
}}
function showPredict(res) {{
  const b = res.body;
  print(`-> HTTP ${{res.status}} (${{res.ms}} ms)`, res.status === 200 ? 'out-dim' : 'out-err');
  if (res.status !== 200) {{ printJSON(b); return; }}
  const sev = b.severity === 'critical' ? 'out-err' : (b.severity === 'high' ? 'out-warn' : 'out-ok');
  print(`threat_score = ${{b.threat_score.toFixed(4)}}   severity = ${{b.severity}}`, sev);
  print(`mitre = ${{b.mitre.technique_id}} (${{b.mitre.technique}})  family = ${{b.mitre.family}}  latency = ${{b.inference_latency_ms}} ms`, 'out-dim');
  const top = (b.xai.top_features || []).slice(0, 3).map(f => `${{f.feature}}: ${{f.contribution.toFixed(3)}}`).join('  ');
  print(`xai top: ${{top}}`, 'out-dim');
}}
async function doHealth() {{
  print('$ health');
  const r = await api('/health');
  print(`status=${{r.body.status}}  model_loaded=${{r.body.model_loaded}}  n_features=${{r.body.n_features}}  threshold=${{r.body.threshold}}`, r.status === 200 ? 'out-ok' : 'out-err');
}}
async function doStats() {{
  print('$ stats');
  const r = await api('/stats');
  printJSON(r.body);
}}
async function doPredict(label) {{
  if (!FLOWS) FLOWS = await (await fetch('/demo_flows')).json();
  const ALIAS = {{
    'port_scanning': 'Port Scanning', 'port scan': 'Port Scanning', 'portscanning': 'Port Scanning',
    'brute_force': 'Brute Force', 'bruteforce': 'Brute Force',
    'dos': 'DoS', 'ddos': 'DoS',
    'web_attacks': 'Web Attacks', 'webattacks': 'Web Attacks', 'web': 'Web Attacks',
    'bots': 'Bots', 'bot': 'Bots',
    'benign': 'Normal Traffic', 'normal': 'Normal Traffic'
  }};
  const key = ALIAS[String(label).toLowerCase().trim()] || label;
  const feats = FLOWS[key];
  if (!feats) {{ print(`keluarga tidak dikenal: ${{label}} (pilihan: port_scanning, brute_force, dos, web_attacks, bots)`, 'out-err'); return; }}
  const r = await api('/predict', {{
    method: 'POST', headers: {{'Content-Type': 'application/json'}},
    body: JSON.stringify({{features: feats, src_ip: '203.0.113.99', dst_ip: '10.0.0.2'}})
  }});
  showPredict(r);
}}
async function run(line) {{
  const parts = line.trim().split(/\\s+/);
  const c = parts[0];
  try {{
    if (c === 'clear') {{ term.innerHTML = ''; return; }}
    else if (c === 'help') {{
      print('Perintah tersedia:', 'out-dim');
      print('  health                  - cek status service & model');
      print('  stats                   - statistik inferensi');
      print('  benign                  - kirim flow normal (Normal Traffic)');
      print('  attack <keluarga>       - kirim flow serangan: port_scanning | brute_force | dos | web_attacks | bots');
      print('  all                     - jalankan semua simulasi');
      print('  clear                   - bersihkan terminal');
    }}
    else if (c === 'health') await doHealth();
    else if (c === 'stats') await doStats();
    else if (c === 'benign') {{ print('$ benign'); await doPredict('Normal Traffic'); }}
    else if (c === 'attack') {{
      print('$ attack ' + (parts[1] || ''));
      if (!parts[1]) {{ print('usage: attack <port_scanning|brute_force|dos|web_attacks|bots>', 'out-warn'); return; }}
      await doPredict(parts[1]);
    }}
    else if (c === 'all') {{
      print('$ all');
      await doHealth();
      print('$ benign'); await doPredict('Normal Traffic');
      for (const f of ['port_scanning','brute_force','dos','web_attacks','bots']) {{
        print('$ attack ' + f); await doPredict(f);
      }}
    }}
    else if (c) print(`perintah tidak dikenal: ${{c}} (ketik help)`, 'out-warn');
  }} catch (e) {{
    print('error: ' + e.message, 'out-err');
  }}
}}
cmd.addEventListener('keydown', async e => {{
  if (e.key === 'Enter') {{
    const v = cmd.value; cmd.value = '';
    if (v.trim()) await run(v);
  }}
}});
print('AI-IDS Terminal — ketik "help" untuk daftar perintah, atau klik tombol di bawah.', 'out-dim');

// ---- sidebar: expand/collapse test scenarios ----
async function loadSidebar() {{
  try {{
    const data = await (await fetch('/scenarios')).json();
    const list = document.getElementById('scn-list');
    list.innerHTML = '';
    for (const s of data) {{
      const div = document.createElement('div');
      div.className = 'scn';
      const esc = t => t.replace(/&/g,'&amp;').replace(/</g,'&lt;');
      div.innerHTML = `
        <div class="scn-head"><span><span class="num">${{esc(s.num)}}</span>${{esc(s.title)}}</span><span class="arrow">▶</span></div>
        <div class="scn-body">
          ${{s.tujuan ? `<p>${{esc(s.tujuan)}}</p>` : ''}}
          ${{s.cmd ? `<pre>${{esc(s.cmd)}}</pre>` : ''}}
        </div>`;
      div.querySelector('.scn-head').addEventListener('click', () => div.classList.toggle('open'));
      list.appendChild(div);
    }}
  }} catch (e) {{
    document.getElementById('scn-list').textContent = 'gagal memuat skenario';
  }}
}}
loadSidebar();
</script>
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
