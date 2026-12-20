"""Runner: isolates broken sources, enforces scope on results, reports only new."""

from __future__ import annotations

import pytest

import vigil.runner as runner
from vigil import report
from vigil.config import Config, Product
from vigil.models import Finding, Severity
from vigil.scope import ScopeGuard
from vigil.state import State


class FakeSource:
    def __init__(self, name, findings=(), raises=None, enabled=True):
        self.name = name
        self.description = name
        self._findings = list(findings)
        self._raises = raises
        self._enabled = enabled
        self.collected_with = None

    def enabled(self, ctx):
        return self._enabled

    def collect(self, ctx):
        self.collected_with = list(ctx.domains)
        if self._raises:
            raise self._raises
        return list(self._findings)


def _f(source, key, asset, sev=Severity.MEDIUM):
    return Finding(source=source, key=key, severity=sev, title=f"Title {key}", asset=asset)


@pytest.fixture
def config(tmp_path):
    return Config(organization="acme", domains=["acme.com"],
                  products=[Product("fortinet", "fortios")], state_dir=tmp_path / ".vigil")


@pytest.fixture
def state(config):
    return State(config.state_dir)


def _verified(monkeypatch, ok: bool):
    monkeypatch.setattr(ScopeGuard, "_check_dns", staticmethod(lambda d, t: ok))
    monkeypatch.setattr(ScopeGuard, "_check_wellknown", staticmethod(lambda d, t: False))


def _sources(monkeypatch, srcs):
    monkeypatch.setattr(runner, "all_sources", lambda: srcs)


def test_run_filters_scope_isolates_errors_and_skips(config, state, monkeypatch):
    _verified(monkeypatch, True)
    good = FakeSource("good", [
        _f("good", "in", "acme.com", Severity.HIGH),
        _f("good", "sub", "mail.acme.com"),
        _f("good", "out", "evil.com"),
        _f("good", "notsub", "notacme.com"),
        _f("good", "prod", "fortinet:fortios", Severity.CRITICAL),
        _f("good", "undeclared-prod", "cisco:ios"),
    ])
    broken = FakeSource("broken", raises=RuntimeError("feed down"))
    after = FakeSource("after", [_f("after", "x", "acme.com", Severity.LOW)])
    off = FakeSource("off", [_f("off", "never", "acme.com")], enabled=False)
    _sources(monkeypatch, [good, broken, after, off])

    r = runner.run(config, state)

    assert r.domains == ["acme.com"]
    assert {f.key for f in r.new} == {"in", "sub", "prod", "x"}
    assert r.total == 4
    assert [f.severity for f in r.new] == sorted((f.severity for f in r.new), reverse=True)
    assert "broken" in r.errors and "feed down" in r.errors["broken"]
    assert r.skipped == ["off"]
    assert off.collected_with is None
    assert after.collected_with == ["acme.com"]

    actions = [row["action"] for row in state.db.execute("SELECT action FROM audit")]
    assert "source.error" in actions and "source.run" in actions
    assert state.verify_audit()

    md = report.markdown("acme", r)
    for key in ("in", "sub", "prod", "x"):
        assert f"Title {key}" in md
    assert "Title out" not in md
    assert "broken failed" in md
    assert "off" in md

    # second run: same facts are not new any more
    r2 = runner.run(config, state)
    assert r2.new == [] and r2.total == 4
    assert "Nothing new" in report.markdown("acme", r2)


def test_only_verified_domains_reach_sources(tmp_path, monkeypatch):
    config = Config(organization="acme", domains=["acme.com", "acme.it"],
                    state_dir=tmp_path / ".vigil")
    state = State(config.state_dir)
    monkeypatch.setattr(ScopeGuard, "_check_dns", staticmethod(lambda d, t: d == "acme.com"))
    monkeypatch.setattr(ScopeGuard, "_check_wellknown", staticmethod(lambda d, t: False))
    src = FakeSource("s", [_f("s", "it", "acme.it"), _f("s", "com", "acme.com")])
    _sources(monkeypatch, [src])

    r = runner.run(config, state)
    assert src.collected_with == ["acme.com"]
    assert [f.key for f in r.new] == ["com"]


def test_no_verified_domains_runs_nothing(config, state, monkeypatch):
    _verified(monkeypatch, False)
    src = FakeSource("s", [_f("s", "a", "acme.com")])
    _sources(monkeypatch, [src])

    r = runner.run(config, state)
    assert r.domains == [] and r.new == []
    assert src.collected_with is None
    assert "No verified domains" in report.markdown("acme", r)
