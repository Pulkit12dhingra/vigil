"""ScopeGuard: nothing is in scope until ownership is proven, and proof expires."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest

from vigil.scope import VERIFY_TTL, ScopeError, ScopeGuard
from vigil.state import State


@pytest.fixture
def state(tmp_path):
    return State(tmp_path / ".vigil")


@pytest.fixture
def guard(state):
    return ScopeGuard(["acme.com", "acme.it"], state)


def _proof(monkeypatch, dns=False, wellknown=False):
    monkeypatch.setattr(ScopeGuard, "_check_dns", staticmethod(lambda d, t: dns))
    monkeypatch.setattr(ScopeGuard, "_check_wellknown", staticmethod(lambda d, t: wellknown))


def test_token_is_stable_per_domain(guard, state):
    t1 = guard.token("acme.com")
    assert t1 == guard.token("acme.com")
    assert t1 == ScopeGuard(["acme.com"], state).token("acme.com")   # survives a new guard
    assert guard.token("acme.it") != t1
    assert t1 in guard.instructions("acme.com")


def test_undeclared_domain_raises(guard):
    with pytest.raises(ScopeError):
        guard.token("evil.com")
    with pytest.raises(ScopeError):
        guard.verify("evil.com")


def test_unverified_by_default(guard):
    assert not guard.is_verified("acme.com")
    assert guard.verified() == []


def test_verify_via_dns(guard, state, monkeypatch):
    seen = {}

    def fake_dns(domain, token):
        seen["args"] = (domain, token)
        return True

    monkeypatch.setattr(ScopeGuard, "_check_dns", staticmethod(fake_dns))
    monkeypatch.setattr(ScopeGuard, "_check_wellknown", staticmethod(lambda d, t: False))

    assert guard.verify("acme.com") == "dns-txt"
    assert seen["args"] == ("acme.com", guard.token("acme.com"))
    assert guard.is_verified("acme.com")
    assert guard.verified() == ["acme.com"]
    row = state.db.execute(
        "SELECT * FROM audit WHERE action='scope.verify' ORDER BY id DESC"
    ).fetchone()
    assert row["target"] == "acme.com" and "dns-txt" in row["data"]


def test_verify_via_wellknown_fallback(guard, monkeypatch):
    _proof(monkeypatch, dns=False, wellknown=True)
    assert guard.verify("acme.com") == "well-known"
    assert guard.is_verified("acme.com")


def test_failed_verify_clears_previous_verification(guard, monkeypatch):
    _proof(monkeypatch, dns=True)
    guard.verify("acme.com")
    _proof(monkeypatch)
    assert guard.verify("acme.com") is None
    assert not guard.is_verified("acme.com")


def test_verification_expires_after_ttl(guard, state, monkeypatch):
    _proof(monkeypatch, dns=True)
    guard.verify("acme.com")

    def age(delta):
        ts = (datetime.now(timezone.utc) - delta).isoformat(timespec="seconds")
        state.db.execute("UPDATE scope SET verified_at=? WHERE domain=?", (ts, "acme.com"))
        state.db.commit()

    age(VERIFY_TTL - timedelta(hours=1))
    assert guard.is_verified("acme.com")
    age(VERIFY_TTL + timedelta(seconds=1))
    assert not guard.is_verified("acme.com")
    assert guard.verified() == []


def test_refresh_reverifies_expired(guard, state, monkeypatch):
    calls = []
    monkeypatch.setattr(ScopeGuard, "_check_dns",
                        staticmethod(lambda d, t: calls.append(d) or True))
    monkeypatch.setattr(ScopeGuard, "_check_wellknown", staticmethod(lambda d, t: False))
    guard.refresh()
    assert sorted(calls) == ["acme.com", "acme.it"]
    calls.clear()
    guard.refresh()                     # still fresh: no new checks
    assert calls == []


def test_require_blocks_and_audits(guard, state):
    with pytest.raises(ScopeError):
        guard.require("acme.com")
    row = state.db.execute(
        "SELECT * FROM audit WHERE action='scope.blocked'"
    ).fetchone()
    assert row is not None and row["target"] == "acme.com"
    assert state.verify_audit()


def test_require_passes_when_verified(guard, state, monkeypatch):
    _proof(monkeypatch, dns=True)
    guard.verify("acme.com")
    guard.require("acme.com")   # does not raise
    assert state.db.execute(
        "SELECT COUNT(*) FROM audit WHERE action='scope.blocked'"
    ).fetchone()[0] == 0
