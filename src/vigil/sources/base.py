"""Contract every early-warning source implements.

A source is PASSIVE: it reads public data about the organisation's verified
domains and declared products. It never sends traffic to the organisation's
systems or anyone else's beyond public data APIs.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Protocol

import httpx

from ..config import Config
from ..models import Finding

USER_AGENT = "vigil/0.1 (open source early warning)"


@dataclass
class Context:
    config: Config
    domains: list[str]          # ONLY verified domains; never use config.domains directly
    http: httpx.Client


class Source(Protocol):
    name: str                   # short id, e.g. "ct-lookalike"
    description: str            # one line for `vigil sources`

    def enabled(self, ctx: Context) -> bool:
        """False when a required setting (API key, product list) is missing."""
        ...

    def collect(self, ctx: Context) -> list[Finding]:
        """Return current findings. Raise on hard failure; the runner isolates errors."""
        ...


def make_http() -> httpx.Client:
    return httpx.Client(timeout=30, headers={"User-Agent": USER_AGENT}, follow_redirects=True)
