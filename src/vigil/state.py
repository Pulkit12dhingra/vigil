"""Local SQLite state: seen findings, verified scope, and a tamper-evident audit log."""

from __future__ import annotations

import hashlib
import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path

from .models import Finding

SCHEMA = """
CREATE TABLE IF NOT EXISTS findings (
    fingerprint TEXT PRIMARY KEY,
    source TEXT, key TEXT, severity INTEGER, title TEXT, asset TEXT,
    detail TEXT, url TEXT, first_seen TEXT, last_seen TEXT
);
CREATE TABLE IF NOT EXISTS scope (
    domain TEXT PRIMARY KEY, token TEXT NOT NULL, verified_at TEXT, method TEXT
);
CREATE TABLE IF NOT EXISTS audit (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts TEXT, action TEXT, target TEXT, data TEXT, prev_hash TEXT, hash TEXT
);
CREATE TABLE IF NOT EXISTS assets (
    host TEXT PRIMARY KEY, domain TEXT, source TEXT, first_seen TEXT, last_seen TEXT
);
"""


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


class State:
    def __init__(self, state_dir: Path, threadsafe: bool = False):
        state_dir.mkdir(parents=True, exist_ok=True)
        # threadsafe=True lets the long-running sensor write from HTTP request
        # threads; the SensorSink serialises those writes behind its own lock.
        self.db = sqlite3.connect(state_dir / "vigil.db", check_same_thread=not threadsafe)
        self.db.row_factory = sqlite3.Row
        self.db.executescript(SCHEMA)

    # --- findings -------------------------------------------------------
    def record(self, findings: list[Finding]) -> list[Finding]:
        """Store findings; return only those never seen before."""
        new = []
        for f in findings:
            row = self.db.execute(
                "SELECT 1 FROM findings WHERE fingerprint=?", (f.fingerprint,)
            ).fetchone()
            if row:
                self.db.execute(
                    "UPDATE findings SET last_seen=? WHERE fingerprint=?", (_now(), f.fingerprint)
                )
                continue
            self.db.execute(
                "INSERT INTO findings VALUES (?,?,?,?,?,?,?,?,?,?)",
                (f.fingerprint, f.source, f.key, int(f.severity), f.title, f.asset,
                 f.detail, f.url, _now(), _now()),
            )
            new.append(f)
        self.db.commit()
        return new

    # --- assets (discovered hosts) ---------------------------------------
    def record_assets(self, items: list[tuple[str, str, str]]) -> list[str]:
        """Store (host, domain, source) rows; return hosts never seen before."""
        new = []
        for host, domain, source in items:
            row = self.db.execute("SELECT 1 FROM assets WHERE host=?", (host,)).fetchone()
            if row:
                self.db.execute("UPDATE assets SET last_seen=? WHERE host=?", (_now(), host))
                continue
            self.db.execute(
                "INSERT INTO assets(host, domain, source, first_seen, last_seen) VALUES (?,?,?,?,?)",
                (host, domain, source, _now(), _now()),
            )
            new.append(host)
        self.db.commit()
        return new

    def known_assets(self) -> list[str]:
        rows = self.db.execute("SELECT host FROM assets ORDER BY host").fetchall()
        return [r["host"] for r in rows]

    # --- scope ------------------------------------------------------------
    def scope_row(self, domain: str) -> sqlite3.Row | None:
        return self.db.execute("SELECT * FROM scope WHERE domain=?", (domain,)).fetchone()

    def set_token(self, domain: str, token: str) -> None:
        self.db.execute(
            "INSERT INTO scope(domain, token) VALUES(?,?) ON CONFLICT(domain) DO NOTHING",
            (domain, token),
        )
        self.db.commit()

    def mark_verified(self, domain: str, method: str) -> None:
        self.db.execute(
            "UPDATE scope SET verified_at=?, method=? WHERE domain=?", (_now(), method, domain)
        )
        self.db.commit()

    def mark_unverified(self, domain: str) -> None:
        self.db.execute("UPDATE scope SET verified_at=NULL, method=NULL WHERE domain=?", (domain,))
        self.db.commit()

    # --- audit log (hash chain: editing any row breaks every later hash) -----
    def audit(self, action: str, target: str, data: dict | None = None) -> None:
        last = self.db.execute("SELECT hash FROM audit ORDER BY id DESC LIMIT 1").fetchone()
        prev = last["hash"] if last else "genesis"
        ts, payload = _now(), json.dumps(data or {}, sort_keys=True)
        digest = hashlib.sha256(f"{prev}|{ts}|{action}|{target}|{payload}".encode()).hexdigest()
        self.db.execute(
            "INSERT INTO audit(ts, action, target, data, prev_hash, hash) VALUES (?,?,?,?,?,?)",
            (ts, action, target, payload, prev, digest),
        )
        self.db.commit()

    def verify_audit(self) -> bool:
        prev = "genesis"
        for r in self.db.execute("SELECT * FROM audit ORDER BY id"):
            expect = hashlib.sha256(
                f"{prev}|{r['ts']}|{r['action']}|{r['target']}|{r['data']}".encode()
            ).hexdigest()
            if r["prev_hash"] != prev or r["hash"] != expect:
                return False
            prev = r["hash"]
        return True
