"""Offline tests for the Cert Spotter backup CT backend of ct-lookalike."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

import httpx
import pytest
import respx

from vigil.config import Config
from vigil.models import Severity
from vigil.sources.base import Context
from vigil.sources.ct import CERTSPOTTER, CTLookalike


def _iso(days_ago: int) -> str:
    return (datetime.now(timezone.utc) - timedelta(days=days_ago)).strftime("%Y-%m-%dT%H:%M:%SZ")


def _iss(names, days_ago=2, sha="a" * 64, iid="1"):
    return {"id": iid, "cert_sha256": sha, "not_before": _iso(days_ago), "dns_names": names}


@pytest.fixture
def ctx():
    # No keywords, so crt.sh is not attempted; only Cert Spotter runs.
    cfg = Config(organization="Acme", domains=["acme.com"], keywords=[])
    with httpx.Client() as http:
        yield Context(config=cfg, domains=["acme.com"], http=http)


def _by_key(findings):
    return {f.key: f for f in findings}


@respx.mock
def test_recent_certs_for_owned_names_become_low_findings(ctx):
    respx.get(CERTSPOTTER).mock(return_value=httpx.Response(200, json=[
        _iss(["acme.com"], sha="b" * 64, iid="1"),
        _iss(["api.acme.com"], sha="c" * 64, iid="2"),      # subdomain, in scope
    ]))
    found = _by_key(CTLookalike().collect(ctx))
    assert set(found) == {f"cert:{'b'*64}:acme.com", f"cert:{'c'*64}:api.acme.com"}
    f = found[f"cert:{'b'*64}:acme.com"]
    assert f.severity == Severity.LOW
    assert f.asset == "acme.com"
    assert f.source == "ct-lookalike"
    assert f.url == f"https://crt.sh/?sha256={'b'*64}"
    assert "Certificate Transparency" in f.detail


@respx.mock
def test_old_certs_ignored(ctx):
    respx.get(CERTSPOTTER).mock(return_value=httpx.Response(200, json=[
        _iss(["acme.com"], days_ago=120),
    ]))
    assert CTLookalike().collect(ctx) == []


@respx.mock
def test_names_outside_domain_dropped(ctx):
    respx.get(CERTSPOTTER).mock(return_value=httpx.Response(200, json=[
        _iss(["acme.com", "evil.com"], sha="d" * 64),
    ]))
    found = CTLookalike().collect(ctx)
    assert [f.asset for f in found] == ["acme.com"]


@respx.mock
def test_wildcard_stripped_and_deduped(ctx):
    respx.get(CERTSPOTTER).mock(return_value=httpx.Response(200, json=[
        _iss(["*.acme.com", "acme.com"], sha="e" * 64),     # same sha+name after strip
    ]))
    found = CTLookalike().collect(ctx)
    keys = sorted(f.key for f in found)
    assert keys == [f"cert:{'e'*64}:acme.com"]


@respx.mock
def test_both_providers_failing_raises(ctx):
    respx.get(CERTSPOTTER).mock(side_effect=httpx.ConnectError("down"))
    with pytest.raises(RuntimeError):
        CTLookalike().collect(ctx)   # no keywords + certspotter down = both failed


@respx.mock
def test_pagination_follows_after(ctx):
    page1 = [_iss(["h%d.acme.com" % i], sha="%064d" % i, iid=str(i)) for i in range(100)]
    page2 = [_iss(["last.acme.com"], sha="f" * 64, iid="100")]
    route = respx.get(CERTSPOTTER)
    route.side_effect = [httpx.Response(200, json=page1), httpx.Response(200, json=page2)]
    found = CTLookalike().collect(ctx)
    assert any(f.asset == "last.acme.com" for f in found)
    assert route.call_count == 2
    assert route.calls[1].request.url.params["after"] == "99"
