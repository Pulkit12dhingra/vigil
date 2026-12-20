"""Offline tests for the crt.sh lookalike source (HTTP mocked with respx)."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

import httpx
import pytest
import respx

from vigil.config import Config
from vigil.models import Severity
from vigil.sources.base import Context
from vigil.sources.ct import CTLookalike, _typosquat_target

CRT = "https://crt.sh/"


def _ts(days_ago: int) -> str:
    return (datetime.now(timezone.utc) - timedelta(days=days_ago)).strftime("%Y-%m-%dT%H:%M:%S")


def _row(names: str, days_ago: int = 2, cert_id: int = 1) -> dict:
    return {"id": cert_id, "name_value": names, "common_name": names.split("\n")[0],
            "not_before": _ts(days_ago), "entry_timestamp": _ts(days_ago) + ".123"}


@pytest.fixture
def ctx():
    cfg = Config(organization="Acme", domains=["acmecorp.com"], keywords=["acmecorp"])
    with httpx.Client() as http:
        yield Context(config=cfg, domains=["acmecorp.com"], http=http)


def _by_key(findings):
    return {f.key: f for f in findings}


@respx.mock
def test_classification_and_own_domain_exclusion(ctx):
    respx.get(CRT).mock(return_value=httpx.Response(200, json=[
        _row("acmecorp.com\nwww.acmecorp.com\n*.mail.acmecorp.com", cert_id=1),   # ours
        _row("acmecorp-login.net", cert_id=2),                                    # phishy
        _row("acmecorpfans.org", cert_id=3),                                      # plain lookalike
    ]))
    found = _by_key(CTLookalike().collect(ctx))
    assert set(found) == {"acmecorp-login.net", "acmecorpfans.org"}
    assert found["acmecorp-login.net"].severity == Severity.HIGH
    assert found["acmecorpfans.org"].severity == Severity.MEDIUM
    f = found["acmecorp-login.net"]
    assert f.asset == "acmecorp.com"
    assert f.source == "ct-lookalike"
    assert f.url == "https://crt.sh/?q=acmecorp-login.net"
    assert "phishing" in f.detail and "registrar" in f.detail


@respx.mock
def test_query_uses_wildcard(ctx):
    route = respx.get(CRT).mock(return_value=httpx.Response(200, json=[]))
    CTLookalike().collect(ctx)
    params = route.calls.last.request.url.params
    assert params["q"] == "%acmecorp%"
    assert params["output"] == "json"


@respx.mock
def test_dedupe_and_wildcard_strip(ctx):
    respx.get(CRT).mock(return_value=httpx.Response(200, json=[
        _row("*.acmecorp-secure.io\nacmecorp-secure.io", cert_id=10),
        _row("ACMECORP-SECURE.IO.", cert_id=11),
    ]))
    found = CTLookalike().collect(ctx)
    assert [f.key for f in found] == ["acmecorp-secure.io"]


@respx.mock
def test_old_certificates_ignored(ctx):
    respx.get(CRT).mock(return_value=httpx.Response(200, json=[
        _row("acmecorp-pay.com", days_ago=90),
    ]))
    assert CTLookalike().collect(ctx) == []


@respx.mock
def test_typosquat_in_san_is_high(ctx):
    # The cert was found via the keyword, but also carries a typo of our domain.
    respx.get(CRT).mock(return_value=httpx.Response(200, json=[
        _row("acmecorpshop.com\nacrnecorp.com\nunrelated-site.com"),
    ]))
    found = _by_key(CTLookalike().collect(ctx))
    assert "unrelated-site.com" not in found
    assert found["acrnecorp.com"].severity == Severity.HIGH
    assert found["acrnecorp.com"].asset == "acmecorp.com"
    assert "typo" in found["acrnecorp.com"].detail


@pytest.mark.parametrize("name", [
    "acrnecorp.com",        # rn -> m
    "acmec0rp.com",         # 0 -> o
    "acmecorp.net",         # same label, other TLD
    "acmecopr.com",         # transposition (distance 2)
    "login.acmecorq.com",   # subdomain of a 1-char typo
])
def test_typosquat_detected(name):
    assert _typosquat_target(name, ["acmecorp.com"]) == "acmecorp.com"


@pytest.mark.parametrize("name", ["example.com", "acmecorp.com", "www.acmecorp.com", "zzzcorp.com"])
def test_typosquat_not_detected(name):
    assert _typosquat_target(name, ["acmecorp.com"]) is None


@respx.mock
def test_timeout_tolerant_per_keyword():
    cfg = Config(organization="Acme", domains=["acmecorp.com"], keywords=["acmecorp", "acme"])
    route = respx.get(CRT)
    route.side_effect = [
        httpx.ReadTimeout("slow"),
        httpx.Response(200, json=[_row("acme-verify.com")]),
    ]
    with httpx.Client() as http:
        found = CTLookalike().collect(Context(config=cfg, domains=["acmecorp.com"], http=http))
    assert [f.key for f in found] == ["acme-verify.com"]
    assert found[0].severity == Severity.HIGH


@respx.mock
def test_all_keywords_failing_raises(ctx):
    respx.get(CRT).mock(side_effect=httpx.ConnectTimeout("down"))
    with pytest.raises(RuntimeError):
        CTLookalike().collect(ctx)


def test_enabled_needs_keywords():
    with httpx.Client() as http:
        on = Context(config=Config("A", ["a.com"], keywords=["a"]), domains=["a.com"], http=http)
        off = Context(config=Config("A", ["a.com"]), domains=["a.com"], http=http)
        assert CTLookalike().enabled(on)
        assert not CTLookalike().enabled(off)
