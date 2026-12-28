"""
Layer 5 - Automated Response / SOAR.

Implements a Graduated Response playbook with risk controls:

  Stage 0 (observe)   : log the alert/incident only (score < t1)
  Stage 1 (notify)    : escalate to the analyst queue (t1 <= score < t2)
  Stage 2 (contain)   : add src_ip to a dynamic blocklist (score >= t2) --
                        performed via a pluggable FirewallDriver (dry-run by
                        default so the lab host is never locked out).

Safety / risk-control mechanisms:
  * Whitelist protection: whitelisted IPs are never blocked.
  * Human-in-the-Loop: actions at Stage 2 are queued for analyst approval
    unless auto_approve is explicitly enabled; approved actions are executed
    and recorded.
  * Rollback: every block has a TTL and can be reverted (unblock).
  * Audit trail: every decision is written to an append-only JSONL file.

The firewall driver is an abstraction: DryRunDriver records intent without
touching the host; IptablesDriver issues real `iptables` rules (requires root)
and is used only when explicitly selected.
"""
from __future__ import annotations

import json
import subprocess
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable


# --------------------------------------------------------------------- drivers
class FirewallDriver:
    def block(self, ip: str, ttl: int) -> dict:
        raise NotImplementedError

    def unblock(self, ip: str) -> dict:
        raise NotImplementedError


class DryRunDriver(FirewallDriver):
    """Records the intended firewall action without modifying the host."""

    def __init__(self) -> None:
        self.calls: list[dict] = []

    def block(self, ip: str, ttl: int) -> dict:
        rec = {"action": "block", "ip": ip, "ttl": ttl, "driver": "dry-run", "ts": time.time()}
        self.calls.append(rec)
        return {"executed": True, "result": "dry-run-logged", **rec}

    def unblock(self, ip: str) -> dict:
        rec = {"action": "unblock", "ip": ip, "driver": "dry-run", "ts": time.time()}
        self.calls.append(rec)
        return {"executed": True, "result": "dry-run-logged", **rec}


class IptablesDriver(FirewallDriver):
    """Real blocking via iptables (requires root; lab only)."""

    def __init__(self, chain: str = "AIIDS_INPUT") -> None:
        self.chain = chain

    def block(self, ip: str, ttl: int) -> dict:
        cmd = ["iptables", "-I", "INPUT", "-s", ip, "-j", "DROP"]
        try:
            subprocess.run(cmd, check=True, capture_output=True, text=True)
            return {"executed": True, "result": " ".join(cmd)}
        except Exception as e:  # noqa: BLE001
            return {"executed": False, "result": str(e)}

    def unblock(self, ip: str) -> dict:
        cmd = ["iptables", "-D", "INPUT", "-s", ip, "-j", "DROP"]
        try:
            subprocess.run(cmd, check=True, capture_output=True, text=True)
            return {"executed": True, "result": " ".join(cmd)}
        except Exception as e:  # noqa: BLE001
            return {"executed": False, "result": str(e)}


# --------------------------------------------------------------------- SOAR
@dataclass
class PlaybookAction:
    incident_id: str
    src_ip: str
    stage: str
    action: str
    status: str  # executed | pending_approval | skipped | failed
    detail: str = ""
    ts: float = field(default_factory=time.time)


class SOAREngine:
    def __init__(
        self,
        driver: FirewallDriver | None = None,
        whitelist: set[str] | None = None,
        t1: float = 0.70,
        t2: float = 0.90,
        block_ttl: int = 3600,
        audit_path: str | Path | None = None,
        auto_approve: bool = False,
    ):
        self.driver = driver or DryRunDriver()
        self.whitelist = whitelist or set()
        self.t1, self.t2 = t1, t2
        self.block_ttl = block_ttl
        self.audit_path = Path(audit_path) if audit_path else None
        self.auto_approve = auto_approve
        self.actions: list[PlaybookAction] = []
        self.pending: list[PlaybookAction] = []
        self.blocked: dict[str, float] = {}

    def _audit(self, a: PlaybookAction) -> None:
        self.actions.append(a)
        if self.audit_path:
            with open(self.audit_path, "a") as fh:
                fh.write(json.dumps(a.__dict__) + "\n")

    def handle_incident(self, incident: dict, now: float | None = None) -> list[PlaybookAction]:
        """Execute the graduated-response playbook for one incident."""
        now = now if now is not None else time.time()
        src = incident["src_ip"]
        score = float(incident.get("max_score", 0.0))
        inc_id = incident["incident_id"]
        out: list[PlaybookAction] = []

        # Stage 0 - always record
        a0 = PlaybookAction(inc_id, src, "observe", "log_alert",
                            "executed", f"score={score:.3f}")
        self._audit(a0)
        out.append(a0)

        # Whitelist guard
        if src in self.whitelist:
            a = PlaybookAction(inc_id, src, "guard", "whitelist_skip", "skipped",
                               "src_ip is whitelisted; no containment")
            self._audit(a)
            out.append(a)
            return out

        if score < self.t1:
            a = PlaybookAction(inc_id, src, "notify", "no_action", "skipped",
                               f"score {score:.3f} < t1={self.t1}")
            self._audit(a)
            out.append(a)
            return out

        # Stage 1 - notify analyst
        a1 = PlaybookAction(inc_id, src, "notify", "escalate_to_analyst", "executed",
                            f"score={score:.3f} >= t1={self.t1}")
        self._audit(a1)
        out.append(a1)

        if score < self.t2:
            return out

        # Stage 2 - contain (block) with HITL gate
        if self.auto_approve:
            res = self.driver.block(src, self.block_ttl)
            self.blocked[src] = now + self.block_ttl
            a2 = PlaybookAction(inc_id, src, "contain", "block_ip", "executed",
                                json.dumps(res))
            self._audit(a2)
            out.append(a2)
        else:
            a2 = PlaybookAction(inc_id, src, "contain", "block_ip", "pending_approval",
                                f"score={score:.3f} >= t2={self.t2}; awaiting analyst")
            self._audit(a2)
            self.pending.append(a2)
            out.append(a2)
        return out

    # ------------------------------------------------------------ HITL actions
    def approve(self, incident_id: str) -> PlaybookAction | None:
        for a in list(self.pending):
            if a.incident_id == incident_id:
                res = self.driver.block(a.src_ip, self.block_ttl)
                self.blocked[a.src_ip] = time.time() + self.block_ttl
                a.status = "executed"
                a.detail = json.dumps(res)
                a.ts = time.time()
                self.pending.remove(a)
                self._audit(a)
                return a
        return None

    def reject(self, incident_id: str, reason: str = "analyst rejected") -> PlaybookAction | None:
        for a in list(self.pending):
            if a.incident_id == incident_id:
                a.status = "rejected"
                a.detail = reason
                a.ts = time.time()
                self.pending.remove(a)
                self._audit(a)
                return a
        return None

    def rollback(self, ip: str) -> PlaybookAction | None:
        """Revert a block (TTL expiry / false positive)."""
        if ip not in self.blocked:
            return None
        res = self.driver.unblock(ip)
        self.blocked.pop(ip, None)
        a = PlaybookAction("rollback", ip, "rollback", "unblock_ip", "executed", json.dumps(res))
        self._audit(a)
        return a

    def expire_blocks(self, now: float | None = None) -> list[str]:
        now = now if now is not None else time.time()
        expired = [ip for ip, t in self.blocked.items() if t <= now]
        for ip in expired:
            self.rollback(ip)
        return expired

    def stats(self) -> dict:
        return {
            "actions_total": len(self.actions),
            "pending_approval": len(self.pending),
            "blocked_ips": len(self.blocked),
            "whitelist_size": len(self.whitelist),
        }
