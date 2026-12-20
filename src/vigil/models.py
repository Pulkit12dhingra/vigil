"""Shared data types. Every source returns a list of Finding."""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import IntEnum


class Severity(IntEnum):
    INFO = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4

    @property
    def label(self) -> str:
        return self.name.lower()


@dataclass(frozen=True)
class Finding:
    """One early-warning signal.

    `key` must be stable across runs for the same underlying fact
    (e.g. the lookalike domain name, or the CVE id + product), so that
    the same signal is reported once, not every day.
    """

    source: str          # source name, e.g. "ct-lookalike"
    key: str             # stable identity of the fact within the source
    severity: Severity
    title: str           # one line, human readable
    asset: str           # the owned domain / product the signal is about
    detail: str = ""     # what it means and what to do
    url: str = ""        # where to look
    observed_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))

    @property
    def fingerprint(self) -> str:
        return hashlib.sha256(f"{self.source}|{self.key}".encode()).hexdigest()[:24]
