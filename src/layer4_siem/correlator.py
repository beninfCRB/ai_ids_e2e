"""
Layer 4 - SIEM & Correlation.

A lightweight, dependency-free SIEM indexer/correlator that:
  * ingests Layer-3 alert JSON objects,
  * maintains a rolling in-memory index (and optional JSONL persistence),
  * performs correlation rules:
      - repeated alerts from the same src_ip within a time window,
      - multi-technique (MITRE) diversity from the same src_ip,
      - high-severity single-shot escalation,
  * emits correlated incident objects that are forwarded to Layer 5 (SOAR).

It is deliberately an "Elastic/Wazuh-style" correlation layer without requiring
a full ELK stack, so the whole 5-layer pipeline runs on a single host.
"""
from __future__ import annotations

import json
import time
from collections import defaultdict, deque
from dataclasses import dataclass, field
from pathlib import Path


@dataclass
class Incident:
    incident_id: str
    src_ip: str
    severity: str
    alert_count: int
    techniques: list[str]
    first_seen: float
    last_seen: float
    max_score: float
    family: str
    alerts: list[dict] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "incident_id": self.incident_id,
            "src_ip": self.src_ip,
            "severity": self.severity,
            "alert_count": self.alert_count,
            "techniques": self.techniques,
            "first_seen": self.first_seen,
            "last_seen": self.last_seen,
            "max_score": self.max_score,
            "family": self.family,
        }


class SIEMCorrelator:
    """Rolling-window correlation over Layer-3 alerts."""

    def __init__(
        self,
        window_seconds: float = 60.0,
        alert_threshold: int = 5,
        technique_threshold: int = 2,
        index_path: str | Path | None = None,
    ):
        self.window_seconds = window_seconds
        self.alert_threshold = alert_threshold
        self.technique_threshold = technique_threshold
        self.index_path = Path(index_path) if index_path else None
        self._by_ip: dict[str, deque] = defaultdict(deque)
        self._incident_seq = 0
        self._incidents: list[Incident] = []
        self._alert_log: list[dict] = []

    def ingest(self, alert: dict, now: float | None = None) -> Incident | None:
        """Ingest one alert. Returns a new Incident when a correlation rule fires."""
        now = now if now is not None else time.time()
        src = alert.get("src_ip") or "unknown"
        self._alert_log.append(alert)
        if self.index_path:
            with open(self.index_path, "a") as fh:
                fh.write(json.dumps(alert) + "\n")

        dq = self._by_ip[src]
        dq.append((now, alert))
        # expire old entries
        while dq and now - dq[0][0] > self.window_seconds:
            dq.popleft()

        alerts = [a for _, a in dq]
        techniques = sorted({a["mitre"]["technique_id"] for a in alerts})
        max_score = max(a["threat_score"] for a in alerts)
        family = alerts[-1]["mitre"]["family"]

        triggered = (
            len(alerts) >= self.alert_threshold
            or len(techniques) >= self.technique_threshold
            or (max_score >= 0.97 and len(alerts) >= 2)
        )
        if not triggered:
            return None

        self._incident_seq += 1
        sev = "critical" if max_score >= 0.95 else "high" if max_score >= 0.8 else "medium"
        inc = Incident(
            incident_id=f"INC-{self._incident_seq:04d}",
            src_ip=src,
            severity=sev,
            alert_count=len(alerts),
            techniques=techniques,
            first_seen=alerts[0]["timestamp"] if isinstance(alerts[0].get("timestamp"), (int, float)) else now,
            last_seen=now,
            max_score=round(max_score, 4),
            family=family,
            alerts=alerts[-20:],
        )
        self._incidents.append(inc)
        # reset the bucket so the next window starts fresh (avoid re-firing)
        self._by_ip[src].clear()
        return inc

    def incidents(self) -> list[dict]:
        return [i.to_dict() for i in self._incidents]

    def stats(self) -> dict:
        return {
            "alerts_ingested": len(self._alert_log),
            "incidents": len(self._incidents),
            "unique_src_ips": len(self._by_ip),
        }
