"""Shared types for the deception sensor (Phase 4).

A HitEvent is one request that reached a decoy (honeypot) endpoint or a canary
token. Because nothing legitimate ever touches a decoy, any hit is already
suspicious; the detector's job is to say how, and how confidently.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone


@dataclass(frozen=True)
class HitEvent:
    """One interaction with a decoy. All of it is attacker-controlled input:
    treat every field as untrusted data, never as something to execute."""
    ts: datetime
    ip: str
    method: str
    path: str
    user_agent: str = ""
    headers: dict[str, str] = field(default_factory=dict)
    query: str = ""
    body_preview: str = ""          # first bytes only; decoys never store real bodies
    kind: str = "honeypot"          # "honeypot" or "canary"
    canary_id: str = ""             # set when kind == "canary"

    @staticmethod
    def now(**kw) -> "HitEvent":
        return HitEvent(ts=datetime.now(timezone.utc), **kw)


@dataclass
class Verdict:
    """The detector's reading of a hit (given the recent history from that IP)."""
    suspicious: bool
    confidence: float               # 0.0 .. 1.0
    labels: list[str] = field(default_factory=list)   # e.g. ["tool:nuclei", "rate:high"]
    reason: str = ""                # one human-readable sentence

    def severity_name(self) -> str:
        """Map confidence to a vigil.models.Severity name (string, to avoid a cycle)."""
        if not self.suspicious:
            return "INFO"
        if self.confidence >= 0.8:
            return "CRITICAL"
        if self.confidence >= 0.5:
            return "HIGH"
        return "MEDIUM"
