"""Canary tokens (honeytokens) for the deception sensor (Phase 4).

A canary token is a unique, unguessable string you plant somewhere only an
intruder would look: a fake credentials file, a stray config value, a decoy
document, a URL like ``/canary/<token>`` left in a comment. Nothing legitimate
ever uses one, so if a token is ever seen — in a request path, a header, a body —
that place was touched by someone who should not have been there.

The store below mints tokens and persists them to a JSON file so the registry
survives a restart. The honeypot/sink (``honeypot.py``) calls :meth:`CanaryStore.match`
on each incoming request's path, query and body preview; when it finds a known
token it tags the ``HitEvent`` with ``kind="canary"`` and ``canary_id`` set, which
the detector then reads as strong evidence of malicious access.
"""

from __future__ import annotations

import json
import secrets
from datetime import datetime, timezone
from pathlib import Path


class CanaryStore:
    """A registry of minted canary tokens, backed by a JSON file.

    Labels are *not* unique: minting the same label twice yields two distinct
    tokens (two decoys with the same purpose planted in two places).
    """

    def __init__(self, path: Path) -> None:
        self.path = Path(path)
        self._canaries: list[dict] = self._load()

    def _load(self) -> list[dict]:
        """Load the registry, tolerating a missing or corrupt file (treat as empty)."""
        try:
            raw = self.path.read_text(encoding="utf-8")
        except (FileNotFoundError, OSError):
            return []
        try:
            data = json.loads(raw)
        except (json.JSONDecodeError, ValueError):
            # A truncated or hand-mangled file must not crash the sensor.
            return []
        if not isinstance(data, list):
            return []
        return [c for c in data if isinstance(c, dict) and "id" in c]

    def _persist(self) -> None:
        """Write the registry to disk, creating the parent directory if needed."""
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.path.write_text(
            json.dumps(self._canaries, indent=2, sort_keys=True),
            encoding="utf-8",
        )

    @staticmethod
    def _record(canary: dict) -> dict:
        """Return a plantable view of a stored canary: the stored fields plus
        a ready-to-use ``url_path`` and ``token`` (both derived from the id)."""
        token = canary["id"]
        return {
            **canary,
            "token": token,
            "url_path": f"/canary/{token}",
        }

    def mint(self, label: str) -> dict:
        """Create a new canary token under ``label`` and persist it.

        Returns a record with the stored fields (``id``, ``label``, ``created_at``)
        plus a ``token`` (the id) and a ``url_path`` (``/canary/<id>``) ready to
        plant. Minting the same label again creates a brand-new token.
        """
        canary = {
            "id": secrets.token_urlsafe(18),
            "label": label,
            "created_at": datetime.now(timezone.utc).isoformat(),
        }
        self._canaries.append(canary)
        self._persist()
        return self._record(canary)

    def match(self, path_or_value: str) -> str | None:
        """Return the canary id whose token appears in ``path_or_value``, else None.

        The token is matched as a substring, so a hit on ``/canary/<id>`` or a
        request body that merely contains the token both match.
        """
        if not path_or_value:
            return None
        for canary in self._canaries:
            if canary["id"] in path_or_value:
                return canary["id"]
        return None

    def all(self) -> list[dict]:
        """List the stored canaries, each as a plantable record."""
        return [self._record(c) for c in self._canaries]
