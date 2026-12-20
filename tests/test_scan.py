"""Integration tests for Phase 3 orchestration (scan.py), everything offline.

Discovery and Exposure are replaced by fakes; the ScopeGuard is made to treat
the declared domains as verified by stubbing its DNS check.
"""

from __future__ import annotations

import pytest

from vigil.config import Config, PrioritizeConfig
from vigil.models import Finding, Severity
from vigil.scan import scan
from vigil.state import State


@pytest.fixture(autouse=True)
def _verified(monkeypatch):
    # Make proof-of-ownership pass without real DNS, so domains count as verified.
    monkeypatch.setattr("vigil.scope.ScopeGuard._check_dns", staticmethod(lambda d, t: True))
    monkeypatch.setattr("vigil.scope.ScopeGuard._check_wellknown", staticmethod(lambda d, t: False))


class FakeDiscovery:
    name = "discovery"
    def available(self):
        return True
    def discover(self, domains, http):
        pairs = [(f"api.{d}", d) for d in domains]
        pairs.append(("evil.com", domains[0]))   # out of scope: must be dropped
        return pairs


class FakeExposure:
    name = "exposure"
    def available(self):
        return True
    def scan(self, targets, http):
        host = targets[0]
        return [
            Finding(source="exposure", key=f"{host}:tmpl", severity=Severity.HIGH,
                    title=f"issue on {host}", asset=host, detail="x"),
            Finding(source="exposure", key="evil.com:tmpl", severity=Severity.CRITICAL,
                    title="issue on evil.com", asset="evil.com", detail="x"),  # dropped
        ]


def _cfg(tmp_path, **kw):
    base = dict(organization="Acme", domains=["acme.com"], state_dir=tmp_path / ".vigil")
    base.update(kw)
    return Config(**base)


def _patch_sources(monkeypatch, disco=FakeDiscovery, expo=FakeExposure):
    monkeypatch.setattr("vigil.sources.discovery.Discovery", disco)
    monkeypatch.setattr("vigil.sources.exposure.Exposure", expo)


def test_no_verified_domains_scans_nothing(tmp_path, monkeypatch):
    monkeypatch.setattr("vigil.scope.ScopeGuard._check_dns", staticmethod(lambda d, t: False))
    _patch_sources(monkeypatch)
    r = scan(_cfg(tmp_path), State(tmp_path / ".vigil"))
    assert r.domains == [] and r.targets == [] and r.new == []


def test_discovery_persists_and_reports_new_hosts(tmp_path, monkeypatch):
    _patch_sources(monkeypatch)
    state = State(tmp_path / ".vigil")
    r = scan(_cfg(tmp_path), state)

    assert "api.acme.com" in r.new_assets
    assert "evil.com" not in r.new_assets                 # out-of-scope dropped
    assert "api.acme.com" in r.targets and "acme.com" in r.targets
    titles = [f.title for f in r.new]
    assert any("New subdomain in scope: api.acme.com" in t for t in titles)
    # Second run: the host is no longer new.
    r2 = scan(_cfg(tmp_path), state)
    assert r2.new_assets == []


def test_active_scan_off_skips_exposure(tmp_path, monkeypatch):
    _patch_sources(monkeypatch)
    r = scan(_cfg(tmp_path, active_scan=False), State(tmp_path / ".vigil"))
    assert not any(f.source == "exposure" for f in r.new)
    assert any("active_scan is off" in n for n in r.notes)


def test_active_scan_on_runs_exposure_in_scope_only(tmp_path, monkeypatch):
    _patch_sources(monkeypatch)
    r = scan(_cfg(tmp_path, active_scan=True), State(tmp_path / ".vigil"))
    expo = [f for f in r.new if f.source == "exposure"]
    assert expo and all(f.asset != "evil.com" for f in expo)   # out-of-scope finding dropped


def test_exposure_skipped_when_binary_missing(tmp_path, monkeypatch):
    class NoExpo(FakeExposure):
        def available(self):
            return False
    _patch_sources(monkeypatch, expo=NoExpo)
    r = scan(_cfg(tmp_path, active_scan=True), State(tmp_path / ".vigil"))
    assert any("nuclei not installed" in n for n in r.notes)


def test_prioritize_result_attached(tmp_path, monkeypatch):
    from vigil.prioritize import Priority, PriorityResult
    _patch_sources(monkeypatch)

    def fake_prio(findings, cfg, http):
        return PriorityResult(summary="top", ranked=[Priority(findings[0], "do this")])

    monkeypatch.setattr("vigil.scan.prioritize", fake_prio)
    cfg = _cfg(tmp_path, active_scan=True,
               prioritize=PrioritizeConfig(enabled=True, api_key="k"))
    r = scan(cfg, State(tmp_path / ".vigil"))
    assert r.priority is not None and r.priority.summary == "top"


def test_discovery_error_recorded(tmp_path, monkeypatch):
    class BrokenDiscovery(FakeDiscovery):
        def discover(self, domains, http):
            raise RuntimeError("subfinder blew up")
    _patch_sources(monkeypatch, disco=BrokenDiscovery)
    r = scan(_cfg(tmp_path), State(tmp_path / ".vigil"))
    assert "discovery" in r.errors and "subfinder blew up" in r.errors["discovery"]
