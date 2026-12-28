#!/usr/bin/env python3
"""Generate every figure/table asset used in the paper (paper/figures/).

Figures produced:
  fig1_architecture.png     5-layer end-to-end block diagram
  fig2_confusion.png        confusion matrix (from training run)
  fig3_xai_global.png       global permutation importance (top 12 features)
  fig4_latency.png          latency distribution + throughput bars
  fig5_mttd_mttr.png        per-attack-family MTTD / MTTR bars
  fig6_response_ladder.png  graduated response ladder + HITL gate
  fig7_metrics_baselines.png baseline comparison (P/R/F1/FPR)

Run: python3 scripts/make_figures.py
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

RES = ROOT / "results"
FIG = ROOT / "paper" / "figures"
FIG.mkdir(parents=True, exist_ok=True)

plt.rcParams.update({
    "font.size": 9,
    "axes.grid": True,
    "grid.alpha": 0.25,
    "figure.dpi": 300,
    "savefig.dpi": 300,
    "savefig.bbox": "tight",
})

C_BLUE = "#1f4e79"
C_ORANGE = "#c55a11"
C_GREEN = "#2e7d32"
C_RED = "#b71c1c"
C_GREY = "#666666"


# --------------------------------------------------------------------------
# Fig 1 - 5-layer architecture block diagram
# --------------------------------------------------------------------------
def fig_architecture() -> None:
    fig, ax = plt.subplots(figsize=(9.4, 5.8))
    ax.set_xlim(0, 100)
    ax.set_ylim(0, 100)
    ax.axis("off")

    # top-down order: L1 at top
    layers = [
        ("L1  Data Collection",
         "NetFlow / Zeek conn.log / PCAP\nCICIDS2017 replay + live tap\n2,520,751 labelled flow records",
         "flow records", C_BLUE),
        ("L2  Ingestion & Preprocessing",
         "schema validation · type coercion\ninf/NaN removal · 52-feature\ncanonical vector · label handling",
         "feature matrix", "#2b6cb0"),
        ("L3  AI Inference Engine",
         "HistGradientBoosting (sklearn) + ONNX\nocclusion XAI · MITRE ATT&CK map\nFastAPI /predict /predict_batch",
         "alert JSON", C_ORANGE),
        ("L4  SIEM & Correlation",
         "60 s rolling window per src_ip\ncount >= 5 OR techniques >= 2\nOR score >= 0.97 escalation",
         "incident", "#7b341e"),
        ("L5  Automated Response (SOAR)",
         "graduated ladder · HITL gate\nwhitelist guard · TTL rollback\nappend-only audit trail",
         "", C_RED),
    ]

    box_h, gap = 13.5, 4.0
    top = 92.0
    for i, (title, body, out, color) in enumerate(layers):
        y = top - i * (box_h + gap) - box_h
        ax.add_patch(plt.Rectangle((2, y), 70, box_h, facecolor=color, alpha=0.10,
                                   edgecolor=color, linewidth=1.6, zorder=2))
        ax.text(4, y + box_h - 3.6, title, fontsize=9.6, fontweight="bold",
                color=color, zorder=3, va="center")
        ax.text(4, y + box_h / 2 - 3.6, body, fontsize=7.0, color="#222222",
                linespacing=1.45, zorder=3, va="center")
        if out:
            ax.annotate("", xy=(73.5, y + box_h / 2), xytext=(72, y + box_h / 2),
                        arrowprops=dict(arrowstyle="-|>", color=color, lw=1.4))
            ax.text(75, y + box_h / 2, out, fontsize=6.8, color="#444444",
                    va="center")
        if i < len(layers) - 1:
            y_next = top - (i + 1) * (box_h + gap)
            ax.annotate("", xy=(37, y_next + box_h + 0.6), xytext=(37, y - 0.6),
                        arrowprops=dict(arrowstyle="-|>", color="#666666", lw=1.2))

    ax.text(2, 98.5, "End-to-End AI Security System — 5-layer pipeline",
            fontsize=11.0, fontweight="bold", va="top")
    ax.text(2, 95.6, "interchangeable Python services "
                     "(docker-compose: layer3-ai, pipeline, layer4-siem, layer5-soar)",
            fontsize=6.9, color="#555555", va="top")

    fig.savefig(FIG / "fig1_architecture.png")
    plt.close(fig)


# --------------------------------------------------------------------------
# Fig 2 - confusion matrix (already rendered by train_model.py, re-plot)
# --------------------------------------------------------------------------
def fig_confusion() -> None:
    m = json.loads((RES / "metrics.json").read_text())
    c = m["HistGradientBoosting"]["confusion"]
    tn, fp, fn, tp = c["tn"], c["fp"], c["fn"], c["tp"]

    fig, ax = plt.subplots(figsize=(4.4, 3.8))
    mat = np.array([[tn, fp], [fn, tp]], dtype=float)
    im = ax.imshow(mat, cmap="Blues")
    ax.set_xticks([0, 1], ["Benign", "Attack"])
    ax.set_yticks([0, 1], ["Benign", "Attack"])
    ax.set_xlabel("Predicted")
    ax.set_ylabel("Actual")
    ax.set_title("Confusion matrix — HistGradientBoosting (resampled test set)",
                 fontsize=8.6)
    for i in range(2):
        for j in range(2):
            ax.text(j, i, f"{int(mat[i, j]):,}", ha="center", va="center",
                    fontsize=10, color="white" if mat[i, j] > mat.max() * 0.55 else "black")
    ax.grid(False)
    fig.colorbar(im, ax=ax, fraction=0.046)
    fig.savefig(FIG / "fig2_confusion.png")
    plt.close(fig)


# --------------------------------------------------------------------------
# Fig 3 - global XAI importance
# --------------------------------------------------------------------------
def fig_xai() -> None:
    x = json.loads((RES / "xai_global.json").read_text())
    feats = x["features"] if isinstance(x, dict) and "features" in x else x
    items = sorted(
        [(d.get("short") or d.get("feature"), float(d.get("importance", 0)))
         for d in feats],
        key=lambda kv: -kv[1],
    )[:12]
    names = [str(n) for n, _ in items][::-1]
    vals = [float(v) for _, v in items][::-1]

    fig, ax = plt.subplots(figsize=(6.2, 4.0))
    ax.barh(names, vals, color=C_BLUE, alpha=0.85)
    ax.set_xlabel("mean drop in F1 on permutation (global importance)")
    ax.set_title("Top-12 flow features — global permutation importance", fontsize=9)
    for i, v in enumerate(vals):
        ax.text(v * 1.01, i, f"{v:.4f}", va="center", fontsize=6.5, color="#333333")
    fig.savefig(FIG / "fig3_xai_global.png")
    plt.close(fig)


# --------------------------------------------------------------------------
# Fig 4 - latency + throughput
# --------------------------------------------------------------------------
def fig_latency() -> None:
    b = json.loads((RES / "latency_bench.json").read_text())

    fig, axes = plt.subplots(1, 2, figsize=(7.6, 3.2))
    # left: latency percentiles
    ax = axes[0]
    labels = ["scoring only", "full alert\n(+XAI+MITRE)"]
    p50 = [b["single_flow_scoring_ms"]["p50"], b["single_flow_full_alert_ms"]["p50"]]
    p95 = [b["single_flow_scoring_ms"]["p95"], b["single_flow_full_alert_ms"]["p95"]]
    p99 = [b["single_flow_scoring_ms"]["p99"], b["single_flow_full_alert_ms"]["p99"]]
    xs = np.arange(2)
    w = 0.24
    ax.bar(xs - w, p50, w, label="p50", color=C_BLUE)
    ax.bar(xs, p95, w, label="p95", color=C_ORANGE)
    ax.bar(xs + w, p99, w, label="p99", color=C_RED)
    ax.set_xticks(xs, labels)
    ax.set_ylabel("latency (ms / flow)")
    ax.set_title("Single-flow inference latency", fontsize=8.6)
    ax.legend(fontsize=7, frameon=False)

    # right: throughput
    ax = axes[1]
    names = ["batch\nscoring", "batch\n+alert", "e2e\nstream"]
    vals = [b["batch_scoring_throughput_flows_s"],
            b["batch_alert_throughput_flows_s"],
            b["e2e_stream_throughput_flows_s"]]
    ax.bar(names, vals, color=[C_BLUE, C_ORANGE, C_GREEN])
    ax.set_ylabel("flows / second")
    ax.set_title("Throughput (batch=2000 flows)", fontsize=8.6)
    ax.set_yscale("log")
    for i, v in enumerate(vals):
        ax.text(i, v * 1.15, f"{v:,.0f}", ha="center", fontsize=7, color="#333333")

    fig.tight_layout()
    fig.savefig(FIG / "fig4_latency.png")
    plt.close(fig)


# --------------------------------------------------------------------------
# Fig 5 - MTTD / MTTR per attack family (from simulation)
# --------------------------------------------------------------------------
def fig_mttd_mttr() -> None:
    s = json.loads((RES / "sim_results.json").read_text())
    fams = list(s["mttd_s"].keys())
    mttd = [s["mttd_s"][f] for f in fams]
    mttr = [s["mttr_s"][f] for f in fams]

    fam_safe = [f.replace(" ", "\n") for f in fams]
    fig, ax = plt.subplots(figsize=(6.4, 3.2))
    xs = np.arange(len(fams))
    w = 0.38
    ax.bar(xs - w / 2, mttd, w, label="MTTD (detect)", color=C_BLUE)
    ax.bar(xs + w / 2, [v if v else 0 for v in mttr], w,
           label="MTTR (contain)", color=C_ORANGE)
    for i, v in enumerate(mttr):
        if v is None:
            ax.text(i + w / 2, 0.02, "whitelisted\nguard", ha="center", fontsize=6.4,
                    color=C_GREY)
    ax.set_xticks(xs, fam_safe)
    ax.set_ylabel("seconds")
    ax.set_title("Per-attack-family detection (MTTD) and response (MTTR) latency",
                 fontsize=8.8)
    ax.legend(fontsize=7.4, frameon=False)
    fig.tight_layout()
    fig.savefig(FIG / "fig5_mttd_mttr.png")
    plt.close(fig)


# --------------------------------------------------------------------------
# Fig 6 - graduated response ladder
# --------------------------------------------------------------------------
def fig_ladder() -> None:
    fig, ax = plt.subplots(figsize=(7.2, 3.4))
    ax.set_xlim(0, 100)
    ax.set_ylim(0, 10)
    ax.axis("off")

    steps = [
        (2, "Stage 0\nOBSERVE", "every alert logged\nscore any", C_GREY),
        (26, "Stage 1\nNOTIFY", "score ≥ 0.70\nanalyst escalated", C_ORANGE),
        (50, "Stage 2\nCONTAIN", "score ≥ 0.90\nblock_ip via firewall", C_RED),
        (74, "GUARD", "whitelist skip\nreversible TTL 1 h", C_BLUE),
    ]
    for x, title, body, color in steps:
        ax.add_patch(plt.Rectangle((x, 2.2), 22, 5.4, facecolor=color, alpha=0.12,
                                   edgecolor=color, linewidth=1.5))
        ax.text(x + 11, 6.35, title, ha="center", fontsize=8.4, fontweight="bold",
                color=color, linespacing=1.2)
        ax.text(x + 11, 3.55, body, ha="center", fontsize=6.8, color="#222222",
                linespacing=1.35)

    # HITL gate above contain
    ax.add_patch(plt.Rectangle((50, 7.8), 22, 1.7, facecolor="#7b341e", alpha=0.18,
                               edgecolor="#7b341e", linewidth=1.3))
    ax.text(61, 8.65, "HITL approval gate", ha="center", fontsize=7.4,
            color="#7b341e", fontweight="bold")

    for x in (24, 48, 72):
        ax.annotate("", xy=(x + 1.6, 4.9), xytext=(x - 1.4, 4.9),
                    arrowprops=dict(arrowstyle="-|>", color="#555555", lw=1.3))

    ax.text(2, 1.0, "escalation ladder — every transition is written to "
                    "results/soar_audit.jsonl (append-only, replayable)",
            fontsize=7.0, color="#444444")
    ax.text(2, 9.6, "Graduated automated response with human-in-the-loop gate",
            fontsize=10, fontweight="bold")
    fig.savefig(FIG / "fig6_response_ladder.png")
    plt.close(fig)


# --------------------------------------------------------------------------
# Fig 7 - baseline comparison
# --------------------------------------------------------------------------
def fig_baselines() -> None:
    m = json.loads((RES / "metrics.json").read_text())
    labels = {"LogisticRegression": "LogReg", "DecisionTree": "Decision Tree",
              "RandomForest": "Random Forest",
              "HistGradientBoosting": "HistGBDT (proposed)",
              "HistGradientBoosting@tuned": "HistGBDT @tuned"}
    keys = ["LogisticRegression", "DecisionTree", "RandomForest",
            "HistGradientBoosting"]
    keys = [k for k in keys if k in m]
    keys += [k for k in ("HistGradientBoosting@tuned",) if k in m]

    P = [m[k]["precision"] for k in keys]
    R = [m[k]["recall"] for k in keys]
    F = [m[k]["f1"] for k in keys]
    FPR = [m[k]["fpr"] for k in keys]

    fig, ax = plt.subplots(figsize=(8.0, 3.3))
    xs = np.arange(len(keys))
    w = 0.19
    ax.bar(xs - 1.5 * w, P, w, label="Precision", color=C_BLUE)
    ax.bar(xs - 0.5 * w, R, w, label="Recall", color=C_GREEN)
    ax.bar(xs + 0.5 * w, F, w, label="F1", color=C_ORANGE)
    ax.bar(xs + 1.5 * w, FPR, w, label="FPR", color=C_RED)
    ax.set_xticks(xs, [labels.get(k, k) for k in keys])
    ax.set_ylim(0, 1.05)
    ax.set_ylabel("score")
    ax.set_title("Baseline comparison on the resampled test set (threshold tuned to FPR ≤ 0.5%)",
                 fontsize=8.6)
    ax.legend(fontsize=7, ncol=4, frameon=False, loc="upper center",
              bbox_to_anchor=(0.5, -0.12))
    fig.tight_layout()
    fig.savefig(FIG / "fig7_metrics_baselines.png")
    plt.close(fig)


def main() -> None:
    fig_architecture()
    fig_confusion()
    fig_xai()
    fig_latency()
    fig_mttd_mttr()
    fig_ladder()
    fig_baselines()
    print("figures written to", FIG)
    for p in sorted(FIG.glob("*.png")):
        print("  ", p.name, p.stat().st_size // 1024, "KB")


if __name__ == "__main__":
    main()
