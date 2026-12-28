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
:root{{--bg:#0a0e17;--panel:#111827;--panel2:#0d1320;--line:#1e293b;--txt:#e2e8f0;--dim:#64748b;--acc:#38bdf8;--ok:#34d399;--warn:#fbbf24;--err:#f87171;--grad:linear-gradient(135deg,#38bdf8,#818cf8)}}
*{{box-sizing:border-box}}
body{{font-family:ui-monospace,Menlo,Consolas,monospace;margin:0;padding:0;color:var(--txt);background:var(--bg);background-image:radial-gradient(ellipse 80% 50% at 50% -10%,rgba(56,189,248,.12),transparent),radial-gradient(ellipse 60% 40% at 90% 110%,rgba(129,140,248,.08),transparent)}}
#layout{{display:flex;gap:1.25rem;align-items:flex-start;max-width:1200px;margin:0 auto;padding:1.5rem 1rem}}
#sidebar{{width:310px;flex-shrink:0;background:var(--panel);border:1px solid var(--line);border-radius:12px;padding:1rem;max-height:calc(100vh - 3rem);overflow-y:auto;position:sticky;top:1.5rem;box-shadow:0 8px 30px rgba(0,0,0,.4)}}
#main{{flex:1;min-width:0}}
h1{{font-size:1.25rem;margin:.2rem 0}} h2{{font-size:.95rem;color:var(--acc);text-transform:uppercase;letter-spacing:.08em;margin:1.4rem 0 .5rem}}
code{{background:#1e293b;padding:.1rem .4rem;border-radius:4px;font-size:.85em}}
table{{border-collapse:collapse;width:100%;margin:.6rem 0;font-size:.85rem}} td{{padding:.45rem .6rem;border-bottom:1px solid var(--line)}} tr:hover td{{background:#141d2e}}
a{{color:var(--acc)}}
.badge{{display:inline-block;background:var(--grad);color:#04121f;font-weight:700;font-size:.68rem;padding:.15rem .55rem;border-radius:99px;letter-spacing:.05em;vertical-align:middle}}
#hero{{background:var(--panel);border:1px solid var(--line);border-radius:12px;padding:1.2rem 1.4rem;margin-bottom:1.25rem;box-shadow:0 8px 30px rgba(0,0,0,.4)}}
#hero h1{{background:var(--grad);-webkit-background-clip:text;background-clip:text;color:transparent;font-size:1.5rem}}
#hero p{{color:var(--dim);margin:.4rem 0 0;font-size:.88rem}}
#members{{display:flex;gap:.5rem;flex-wrap:wrap;margin-top:.8rem}}
.member{{background:var(--panel2);border:1px solid var(--line);border-radius:8px;padding:.35rem .8rem;font-size:.8rem;transition:.15s}}
.member:hover{{border-color:var(--acc);transform:translateY(-1px)}}
.scn{{border-bottom:1px solid var(--line)}}
.scn:last-child{{border-bottom:none}}
.scn-head{{display:flex;justify-content:space-between;align-items:center;padding:.55rem .4rem;cursor:pointer;user-select:none;border-radius:6px;transition:.12s;font-size:.85rem}}
.scn-head:hover{{background:#182234}}
.scn-head .num{{color:var(--acc);font-size:.72rem;margin-right:.5rem;background:#0c1a28;padding:.1rem .45rem;border-radius:4px}}
.scn-head .arrow{{color:var(--dim);font-size:.65rem;transition:transform .2s}}
.scn.open .scn-head .arrow{{transform:rotate(90deg);color:var(--acc)}}
.scn-body{{max-height:0;overflow:hidden;transition:max-height .25s ease;font-size:.78rem;color:#94a3b8}}
.scn.open .scn-body{{max-height:400px}}
.scn-body-inner{{padding:.1rem .4rem .7rem}}
.scn-body pre{{background:#05080f;border:1px solid var(--line);border-radius:6px;padding:.55rem;overflow-x:auto;font-size:.68rem;color:#86efac;margin:.4rem 0;white-space:pre-wrap;word-break:break-all}}
#termwrap{{background:var(--panel);border:1px solid var(--line);border-radius:12px;overflow:hidden;box-shadow:0 8px 30px rgba(0,0,0,.4)}}
#termbar{{display:flex;align-items:center;gap:.4rem;padding:.55rem .9rem;background:var(--panel2);border-bottom:1px solid var(--line)}}
.dot{{width:11px;height:11px;border-radius:50%}}
#termtitle{{margin-left:.5rem;font-size:.75rem;color:var(--dim)}}
#term{{padding:.9rem;height:360px;overflow-y:auto;font-size:.84rem;line-height:1.55;white-space:pre-wrap;word-break:break-all}}
#cmdrow{{display:flex;border-top:1px solid var(--line)}}
#prompt{{padding:.65rem .4rem .65rem .9rem;color:var(--ok);font-size:.85rem;user-select:none}}
#cmd{{flex:1;background:transparent;color:var(--ok);border:none;outline:none;padding:.65rem .9rem .65rem 0;font-family:inherit;font-size:.85rem}}
#cmd::placeholder{{color:#334155}}
#btns{{display:flex;flex-wrap:wrap;gap:.4rem;margin:.7rem 0}}
.btn{{background:var(--panel2);color:var(--txt);border:1px solid var(--line);border-radius:8px;padding:.4rem .75rem;cursor:pointer;font-family:inherit;font-size:.76rem;transition:.15s}}
.btn:hover{{border-color:var(--acc);color:var(--acc);transform:translateY(-1px)}}
.btn.atk:hover{{border-color:var(--err);color:var(--err)}}
.btn.go{{background:var(--grad);color:#04121f;font-weight:700;border:none}}
.btn.go:hover{{filter:brightness(1.15);color:#04121f}}
.out-ok{{color:var(--ok)}} .out-warn{{color:var(--warn)}} .out-err{{color:var(--err)}} .out-dim{{color:var(--dim)}}
.out-line{{animation:fadein .25s ease}}
@keyframes fadein{{{{from{{{{opacity:0;transform:translateY(3px)}}}}to{{{{opacity:1;transform:none}}}}}}}}
.scorebar{{display:inline-block;width:120px;height:8px;background:#1e293b;border-radius:99px;overflow:hidden;vertical-align:middle;margin-left:.5rem}}
.scorebar i{{display:block;height:100%;background:var(--grad);border-radius:99px;transition:width .5s ease}}
@media(max-width:860px){{#layout{{flex-direction:column}}#sidebar{{width:100%;position:static;max-height:none}}}}
</style></head><body>
<div id="layout">
<aside id="sidebar">
<h2 style="margin-top:0">Skenario Pengujian</h2>
<div id="scn-list"><span class="out-dim">memuat...</span></div>
</aside>
<div id="main">
<div id="hero">
<h1>AI-IDS Layer 3 Inference Engine <span class="badge">LIVE</span></h1>
<p>Deteksi intrusi berbasis machine learning &middot; CICIDS2017 &middot; HistGradientBoosting &middot; 52 fitur</p>
<div id="members">
<span class="member">Beni Nurfauzi</span>
<span class="member">Gilang Pratami</span>
<span class="member">M. Ricky Perdana</span>
</div>
</div>
<h2>Terminal Simulasi</h2>
<div id="termwrap">
<div id="termbar">
<span class="dot" style="background:#f87171"></span><span class="dot" style="background:#fbbf24"></span><span class="dot" style="background:#34d399"></span>
<span id="termtitle">ai-ids@tugas4:~</span>
</div>
<div id="term"></div>
<div id="cmdrow"><span id="prompt">$</span><input id="cmd" placeholder="ketik perintah... (help)" autocomplete="off" spellcheck="false"></div>
</div>
<div id="btns">
<button class="btn go" onclick="run('all')">▶ Jalankan Semua</button>
<button class="btn" onclick="run('health')">health</button>
<button class="btn" onclick="run('stats')">stats</button>
<button class="btn" onclick="run('benign')">benign</button>
<button class="btn atk" onclick="run('attack port_scanning')">port_scanning</button>
<button class="btn atk" onclick="run('attack brute_force')">brute_force</button>
<button class="btn atk" onclick="run('attack dos')">dos</button>
<button class="btn atk" onclick="run('attack web_attacks')">web_attacks</button>
<button class="btn atk" onclick="run('attack bots')">bots</button>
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
  d.className = 'out-line' + (cls ? ' ' + cls : '');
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
  const pct = Math.min(100, Math.round(b.threat_score * 100));
  print(`threat_score = ${{b.threat_score.toFixed(4)}}  [${{'█'.repeat(Math.round(pct/5)).padEnd(20,'░')}}] ${{pct}}%  severity = ${{b.severity}}`, sev);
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
      div.querySelector('.scn-head').addEventListener('click', () => {{
        const wasOpen = div.classList.contains('open');
        document.querySelectorAll('.scn.open').forEach(x => x.classList.remove('open'));
        if (!wasOpen) div.classList.add('open');
      }});
      div.style.opacity = '0';
      div.style.transform = 'translateY(6px)';
      list.appendChild(div);
      setTimeout(() => {{ div.style.transition = 'opacity .3s,transform .3s'; div.style.opacity = '1'; div.style.transform = 'none'; }}, 40 * data.indexOf(s));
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
