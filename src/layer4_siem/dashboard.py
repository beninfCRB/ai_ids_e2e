#!/usr/bin/env python3
"""
Layer 4 - SIEM dashboard renderer (evidence artifact).

Produces a self-contained HTML page (results/siem_dashboard.html) plus a static
PNG snapshot (paper/figures/fig8_siem_dashboard.png) built from the correlated
incident stream. This is the "SIEM dashboard evidence" required by the guide.

The dashboard shows:
  * incident table (id, src_ip, severity, alert count, techniques, family, score),
  * severity distribution,
  * top source IPs bar chart,
  * timeline of incidents (simulated clock).

Run: python3 src/layer4_siem/dashboard.py
"""
from __future__ import annotations

import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
RES = ROOT / "results"
FIG = ROOT / "paper" / "figures"
FIG.mkdir(parents=True, exist_ok=True)

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np

C_BLUE = "#1f4e79"
C_ORANGE = "#c55a11"
C_RED = "#b71c1c"
C_GREEN = "#2e7d32"


def load_incidents() -> list[dict]:
    for name in ("stream_incidents.json", "incidents.json"):
        p = RES / name
        if p.exists():
            try:
                d = json.loads(p.read_text())
                if isinstance(d, list) and d:
                    return d
            except json.JSONDecodeError:
                pass
    return []


def render_html(incidents: list[dict]) -> None:
    sev_order = {"critical": 0, "high": 1, "medium": 2}
    incidents = sorted(incidents, key=lambda i: (sev_order.get(i.get("severity"), 3),
                                                 -i.get("alert_count", 0)))
    rows = "".join(
        f"<tr><td>{i.get('incident_id','')}</td><td>{i.get('src_ip','')}</td>"
        f"<td class='sev-{i.get('severity','')}'>{i.get('severity','')}</td>"
        f"<td>{i.get('alert_count','')}</td><td>{','.join(i.get('techniques',[]))}</td>"
        f"<td>{i.get('family','')}</td><td>{i.get('max_score','')}</td></tr>"
        for i in incidents[:200]
    )
    html = f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<title>AI-IDS SIEM Dashboard</title>
<style>
 body {{ font-family: -apple-system, "Segoe UI", Helvetica, Arial, sans-serif; margin: 24px;
        background:#f6f7f9; color:#1a202c; }}
 h1 {{ font-size: 20px; margin: 0 0 4px; }}
 .sub {{ color:#666; font-size:12px; margin-bottom:16px; }}
 .cards {{ display:flex; gap:12px; margin-bottom:18px; }}
 .card {{ background:#fff; border-radius:8px; padding:12px 16px; flex:1;
          box-shadow: 0 1px 3px rgba(0,0,0,.08); }}
 .card .num {{ font-size:22px; font-weight:700; }}
 .card .lbl {{ font-size:11px; color:#666; text-transform:uppercase; letter-spacing:.04em; }}
 table {{ border-collapse: collapse; width:100%; background:#fff; font-size:12px;
          box-shadow:0 1px 3px rgba(0,0,0,.08); border-radius:8px; overflow:hidden; }}
 th {{ background:#1f4e79; color:#fff; text-align:left; padding:8px 10px; font-weight:600;
       font-size:11px; text-transform:uppercase; letter-spacing:.03em; }}
 td {{ padding:6px 10px; border-bottom:1px solid #eef0f3; }}
 tr:hover td {{ background:#f0f6ff; }}
 .sev-critical {{ color:#b71c1c; font-weight:700; }}
 .sev-high {{ color:#c55a11; font-weight:600; }}
 .sev-medium {{ color:#666; }}
</style></head><body>
<h1>AI-IDS SIEM — Correlated Incidents</h1>
<div class="sub">Layer 4 correlation over Layer-3 alerts (rolling 60 s window ·
count ≥ 5 OR distinct techniques ≥ 2 OR score ≥ 0.97)</div>
<div class="cards">
  <div class="card"><div class="num">{len(incidents)}</div><div class="lbl">incidents</div></div>
  <div class="card"><div class="num">{sum(i.get('alert_count',0) for i in incidents)}</div>
    <div class="lbl">alerts correlated</div></div>
  <div class="card"><div class="num">{len({i.get('src_ip') for i in incidents})}</div>
    <div class="lbl">unique source IPs</div></div>
  <div class="card"><div class="num">{sum(1 for i in incidents if i.get('severity')=='critical')}</div>
    <div class="lbl">critical</div></div>
</div>
<table><thead><tr>
<th>Incident</th><th>Source IP</th><th>Severity</th><th>Alerts</th>
<th>MITRE techniques</th><th>Family</th><th>Max score</th>
</tr></thead><tbody>{rows}</tbody></table>
<p class="sub" style="margin-top:14px">Generated from <code>results/stream_incidents.json</code> —
the same JSON spool a Logstash→Elasticsearch→Kibana shipper would ingest.</p>
</body></html>"""
    (RES / "siem_dashboard.html").write_text(html)
    print("wrote", RES / "siem_dashboard.html")


def render_snapshot(incidents: list[dict]) -> None:
    if not incidents:
        return
    fams = {}
    sevs = {}
    ips = {}
    for i in incidents:
        f = i.get("family", "unknown")
        fams[f] = fams.get(f, 0) + 1
        s = i.get("severity", "medium")
        sevs[s] = sevs.get(s, 0) + 1
        ip = i.get("src_ip", "?")
        ips[ip] = ips.get(ip, 0) + 1

    fig = plt.figure(figsize=(9.0, 5.0))
    fig.patch.set_facecolor("#f6f7f9")
    gs = fig.add_gridspec(2, 3, height_ratios=[1.0, 1.6], hspace=0.55, wspace=0.32)

    # header text
    fig.text(0.02, 0.96, "AI-IDS SIEM dashboard — correlated incidents",
             fontsize=13, fontweight="bold")
    fig.text(0.02, 0.925,
             "Layer 4 rolling-window correlation over Layer-3 alerts",
             fontsize=8, color="#555")

    # cards
    card_vals = [
        (len(incidents), "incidents"),
        (sum(i.get("alert_count", 0) for i in incidents), "alerts correlated"),
        (len(ips), "unique source IPs"),
    ]
    for j, (num, lbl) in enumerate(card_vals):
        ax = fig.add_subplot(gs[0, j])
        ax.axis("off")
        ax.add_patch(plt.Rectangle((0.02, 0.12), 0.96, 0.8, transform=ax.transAxes,
                                   facecolor="#ffffff", edgecolor="#dde2e8", lw=1))
        ax.text(0.5, 0.58, f"{num:,}", transform=ax.transAxes, ha="center",
                fontsize=18, fontweight="bold", color="#1a202c")
        ax.text(0.5, 0.31, lbl.upper(), transform=ax.transAxes, ha="center",
                fontsize=6.6, color="#666")

    # family distribution
    ax = fig.add_subplot(gs[1, 0:2])
    fs = sorted(fams.items(), key=lambda kv: -kv[1])
    if fs:
        ax.barh([k for k, _ in fs][::-1], [v for _, v in fs][::-1], color=C_BLUE, alpha=0.85)
    ax.set_title("Incidents by attack family", fontsize=8.5)
    ax.tick_params(labelsize=7)
    ax.set_xlabel("incidents", fontsize=7)

    # severity
    ax = fig.add_subplot(gs[1, 2])
    order = ["critical", "high", "medium"]
    vals = [sevs.get(s, 0) for s in order]
    ax.bar(order, vals, color=[C_RED, C_ORANGE, "#888888"])
    ax.set_title("Severity distribution", fontsize=8.5)
    ax.tick_params(labelsize=7)
    ax.set_ylabel("incidents", fontsize=7)

    fig.savefig(FIG / "fig8_siem_dashboard.png", facecolor=fig.get_facecolor())
    plt.close(fig)
    print("wrote", FIG / "fig8_siem_dashboard.png")


def main() -> None:
    inc = load_incidents()
    print("incidents loaded:", len(inc))
    render_html(inc)
    render_snapshot(inc)


if __name__ == "__main__":
    main()
