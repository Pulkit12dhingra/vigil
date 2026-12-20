"""Registry of early-warning sources."""

from __future__ import annotations

from .base import Context, Source
from .breach import BreachExposure
from .ct import CTLookalike
from .kev import KevExposure


def all_sources() -> list[Source]:
    return [CTLookalike(), KevExposure(), BreachExposure()]


__all__ = ["Context", "Source", "all_sources"]
