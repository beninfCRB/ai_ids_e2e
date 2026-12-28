#!/usr/bin/env python3
"""
Run the timed attack simulation through all 5 layers.

Reads results/sim_events.jsonl, replays events in order and routes each
through:
  L2 (feature vector) -> L3 (model inference) -> L4 (SIEM correlation) ->
  L5 (SOAR graduated response + HITL + whitelist + rollback).

Timing model (important):
  * All timestamps are derived from the SIMULATED clock `e["t"]` (seconds),
    never from wall-clock time, so MTTD/MTTR are deterministic and meaningful.
  * MTTD  = first alert for a family - first malicious flow of that family.
    (A correlation window means the alert only fires after a few flows; the
    MTTD therefore reflects the detection pipeline latency, not 0.)
  * MTTR  = containment action time - incident creation time, where the
    analyst review step adds a configurable HITL latency (default 0.5 s).

Validates:
  * whitelisted IP is never blocked,
  * rollback restores a blocked IP,
  * HITL: block stays pending until analyst approval,
  * graduated response stages (observe / notify / contain) are all exercised.

Writes results/sim_results.json
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

import joblib
import numpy as np

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from src.layer2_ingestion.schema import FEATURES  # noqa: E402
from src.layer4_siem.correlator import SIEMCorrelator  # noqa: E402
from src.layer5_soar.playbook import SOAREngine, DryRunDriver  # noqa: E402

RES = ROOT / "results"
ANALYST_REVIEW_LATENCY_S = 0.5  # simulated human-in-the-loop review time
BATCH_WINDOW_S = 0.25           # L2/L3 micro-batch aggregation window (streams)


def mitre_from_features(feats: dict) -> dict:
    dst_port = int(float(feats.get("Destination Port", 0) or 0))
    fwd_packets = float(feats.get("Total Fwd Packets", 0) or 0)
    flow_pkts = float(feats.get("Flow Packets/s", 0) or 0)
    flow_iat = float(feats.get("Flow IAT Mean", 0) or 0)
    if dst_port in (80, 443, 8080):
        return {"technique_id": "T1190", "technique": "Exploit Public-Facing Application",
                "tactic": "Initial Access", "family": "Web Attacks"}
    if dst_port in (22, 21, 23, 3389, 445) and fwd_packets > 3:
        return {"technique_id": "T1110", "technique": "Brute Force",
                "tactic": "Credential Access", "family": "Brute Force"}
    if flow_pkts > 500 or fwd_packets > 10:
        return {"technique_id": "T1498", "technique": "Network Denial of Service",
                "tactic": "Impact", "family": "DoS/DDoS"}
    if dst_port in (0, 1) or fwd_packets <= 2:
        return {"technique_id": "T1046", "technique": "Network Service Discovery",
                "tactic": "Discovery", "family": "Port Scanning"}
    if 0 < flow_iat < 1000:
        return {"technique_id": "T1071", "technique": "Application Layer Protocol",
                "tactic": "Command and Control", "family": "Bots"}
    return {"technique_id": "T1071", "technique": "Application Layer Protocol",
            "tactic": "Command and Control", "family": "Anomaly"}


def main() -> None:
    bundle = joblib.load(ROOT / "artifacts" / "model.pkl")
    model = bundle["model"]
    threshold = float(bundle["threshold"])

    events = [json.loads(l) for l in open(RES / "sim_events.jsonl")]
    events.sort(key=lambda e: e["t"])
    t0_sim = events[0]["t"]

    whitelisted_attacker = "203.0.113.10"  # Port Scanning attacker -> whitelist guard
    siem = SIEMCorrelator(window_seconds=30, alert_threshold=5, technique_threshold=2,
                          index_path=RES / "sim_siem_index.jsonl")
    soar = SOAREngine(driver=DryRunDriver(), whitelist={whitelisted_attacker},
                      t1=0.70, t2=0.90, audit_path=RES / "sim_soar_audit.jsonl",
                      auto_approve=False)

    alerts = []
    incidents = []
    first_attack_t: dict[str, float] = {}
    first_alert_t: dict[str, float] = {}
    incident_t: dict[str, float] = {}
    contain_t: dict[str, float] = {}
    hitl_reviews = []

    X = np.stack([np.array([float(e["features"][f]) for f in FEATURES], dtype=np.float32) for e in events])
    proba = model.predict_proba(X)[:, 1]

    # Streaming micro-batch model: events are buffered for BATCH_WINDOW_S and
    # scored when the window closes. The alert timestamp is the window-close
    # time (when the batch is actually processed), which is what a real
    # streaming pipeline (Kafka consumer + inference service) would incur.
    batch_end = events[0]["t"] + BATCH_WINDOW_S
    pending: list[tuple[dict, float]] = []

    def flush(batch: list[tuple[dict, float]], t_close: float) -> None:
        for e, score in batch:
            if score < threshold:
                continue
            mitre = mitre_from_features(e["features"])
            alert = {
                "schema_version": "1.0",
                "alert_id": f"AIIDS-SIM-{len(alerts):06d}",
                "timestamp": t_close,
                "threat_score": round(float(score), 4),
                "severity": "critical" if score >= 0.9 else "high" if score >= 0.7 else "medium",
                "src_ip": e["src_ip"],
                "dst_ip": e["dst_ip"],
                "mitre": mitre,
                "xai": {"method": "occlusion", "top_features": []},
                "ground_truth": e["label"],
            }
            alerts.append(alert)
            if e["is_attack"]:
                first_alert_t.setdefault(e["label"], t_close)

            inc = siem.ingest(alert, now=t_close)
            if inc is not None:
                incidents.append(inc.to_dict())
                incident_t.setdefault(inc.src_ip, t_close)
                actions = soar.handle_incident(inc.to_dict(), now=t_close)
                for a in actions:
                    if a.action == "block_ip" and a.status == "pending_approval":
                        t_approve = t_close + ANALYST_REVIEW_LATENCY_S
                        res = soar.approve(a.incident_id)
                        if res and res.status == "executed":
                            res.ts = t_approve
                            contain_t.setdefault(inc.src_ip, t_approve)
                            hitl_reviews.append({
                                "incident_id": a.incident_id, "src_ip": inc.src_ip,
                                "pending_at": t_close, "approved_at": t_approve,
                                "review_latency_s": ANALYST_REVIEW_LATENCY_S,
                            })

    for e, score in zip(events, proba):
        t = e["t"]
        if e["is_attack"]:
            first_attack_t.setdefault(e["label"], t)
        if t >= batch_end:
            flush(pending, batch_end)
            pending = []
            batch_end = t + BATCH_WINDOW_S
        pending.append((e, score))
    if pending:
        flush(pending, batch_end)

    ip_to_label = {e["src_ip"]: e["label"] for e in events if e["is_attack"]}
    label_to_ip = {v: k for k, v in ip_to_label.items()}

    per_family = {}
    for lbl, t0 in first_attack_t.items():
        ip = label_to_ip.get(lbl)
        mttd = (first_alert_t[lbl] - t0) if lbl in first_alert_t else None
        mttr = (contain_t[ip] - incident_t[ip]) if (ip in contain_t and ip in incident_t) else None
        per_family[lbl] = {
            "attacker_ip": ip,
            "first_attack_t": round(t0 - t0_sim, 4),
            "first_alert_t": round(first_alert_t[lbl] - t0_sim, 4) if lbl in first_alert_t else None,
            "incident_t": round(incident_t[ip] - t0_sim, 4) if ip in incident_t else None,
            "containment_t": round(contain_t[ip] - t0_sim, 4) if ip in contain_t else None,
            "mttd_s": round(mttd, 4) if mttd is not None else None,
            "mttr_s": round(mttr, 4) if mttr is not None else None,
            "contained": ip in contain_t,
            "whitelisted": ip == whitelisted_attacker,
        }

    whitelisted_ip = whitelisted_attacker
    wl_skipped = any(a.src_ip == whitelisted_ip and a.status == "skipped" for a in soar.actions)
    wl_blocked = any(a.src_ip == whitelisted_ip and a.action == "block_ip" and a.status == "executed"
                     for a in soar.actions)

    rolled_back = None
    if soar.blocked:
        ip = next(iter(soar.blocked))
        rb = soar.rollback(ip)
        rolled_back = {"ip": ip, "result": rb.status if rb else None, "in_blocked_after": ip in soar.blocked}

    stages = sorted({a.stage for a in soar.actions})
    results = {
        "n_events": len(events),
        "n_alerts": len(alerts),
        "n_incidents": len(incidents),
        "per_family": per_family,
        "mttd_s": {k: v["mttd_s"] for k, v in per_family.items()},
        "mttr_s": {k: v["mttr_s"] for k, v in per_family.items()},
        "validation": {
            "whitelist_skipped": wl_skipped,
            "whitelist_blocked": wl_blocked,
            "rollback": rolled_back,
            "hitl_pending_exercised": any(r["review_latency_s"] > 0 for r in hitl_reviews),
            "hitl_reviews": hitl_reviews,
            "stages_exercised": stages,
        },
        "soar_stats": soar.stats(),
        "siem_stats": siem.stats(),
    }
    (RES / "sim_results.json").write_text(json.dumps(results, indent=2, default=str))
    print(json.dumps(results, indent=2, default=str))


if __name__ == "__main__":
    main()
