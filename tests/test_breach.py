"""BreachExposure against a mocked HIBP API (offline)."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path

import httpx
import pytest
import respx

from vigil.config import Config
from vigil.models import Severity
from vigil.sources import breach as breach_mod
from vigil.sources.base import Context
from vigil.sources.breach import API, BreachExposure


def _ctx(tmp_path: Path, domains=("acme.com",), key="k3y") -> Context:
    cfg = Config(organization="acme", domains=list(domains), hibp_api_key=key,
                 state_dir=tmp_path / ".vigil")
    return Context(config=cfg, domains=list(domains), http=httpx.Client())


def _iso(dt: datetime) -> str:
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


RECENT = _iso(datetime.now(timezone.utc) - timedelta(days=10))
OLD = _iso(datetime.now(timezone.utc) - timedelta(days=900))

CATALOG = [
    {"Name": "FreshLeak", "Title": "Fresh Leak", "BreachDate": "2026-11-01",
     "AddedDate": RECENT, "DataClasses": ["Email addresses", "Passwords"], "IsVerified": True},
    {"Name": "OldLeak", "Title": "Old Leak", "BreachDate": "2019-01-01",
     "AddedDate": OLD, "DataClasses": ["Email addresses", "Passwords"], "IsVerified": True},
    {"Name": "Spammy", "Title": "Spam List", "BreachDate": "2020-05-05",
     "AddedDate": RECENT, "DataClasses": ["Email addresses", "Names"], "IsVerified": False},
]


def test_enabled_requires_key(tmp_path):
    assert BreachExposure().enabled(_ctx(tmp_path))
    assert not BreachExposure().enabled(_ctx(tmp_path, key=""))


@respx.mock
def test_one_finding_per_domain_breach_with_severity(tmp_path):
    route = respx.get(f"{API}/breacheddomain/acme.com").respond(200, json={
        "mario": ["FreshLeak", "Spammy"],
        "anna": ["FreshLeak"],
        "bob": ["OldLeak"],
    })
    respx.get(f"{API}/breaches").respond(200, json=CATALOG)

    found = BreachExposure().collect(_ctx(tmp_path))
    by_key = {f.key: f for f in found}

    assert set(by_key) == {"acme.com:FreshLeak", "acme.com:OldLeak", "acme.com:Spammy"}
    assert route.calls[0].request.headers["hibp-api-key"] == "k3y"

    fresh = by_key["acme.com:FreshLeak"]
    assert fresh.severity == Severity.CRITICAL
    assert fresh.asset == "acme.com"
    assert fresh.source == "breach-exposure"
    assert "2 account(s)" in fresh.title
    assert "anna@" in fresh.detail and "mario@" in fresh.detail
    assert "password reset" in fresh.detail
    assert fresh.url == "https://haveibeenpwned.com/PwnedWebsites#FreshLeak"

    assert by_key["acme.com:OldLeak"].severity == Severity.HIGH
    spam = by_key["acme.com:Spammy"]
    assert spam.severity == Severity.MEDIUM
    assert "unverified" in spam.detail


@respx.mock
def test_examples_capped_at_five(tmp_path):
    aliases = {f"user{i}": ["OldLeak"] for i in range(8)}
    respx.get(f"{API}/breacheddomain/acme.com").respond(200, json=aliases)
    respx.get(f"{API}/breaches").respond(200, json=CATALOG)

    [f] = BreachExposure().collect(_ctx(tmp_path))
    assert "8 account(s)" in f.title
    assert f.detail.count("@") == 5
    assert "and 3 more" in f.detail


@respx.mock
def test_404_means_no_breaches_and_skips_catalog(tmp_path):
    respx.get(f"{API}/breacheddomain/acme.com").respond(404)
    catalog = respx.get(f"{API}/breaches").respond(200, json=CATALOG)
    assert BreachExposure().collect(_ctx(tmp_path)) == []
    assert not catalog.called


@respx.mock
@pytest.mark.parametrize("status", [401, 403])
def test_unauthorized_mentions_dashboard_verification(tmp_path, status):
    respx.get(f"{API}/breacheddomain/acme.com").respond(status)
    with pytest.raises(RuntimeError, match="verified in the HIBP dashboard"):
        BreachExposure().collect(_ctx(tmp_path))


@respx.mock
def test_429_retries_once_honouring_retry_after(tmp_path, monkeypatch):
    slept = []
    monkeypatch.setattr(breach_mod.time, "sleep", lambda s: slept.append(s))
    respx.get(f"{API}/breacheddomain/acme.com").mock(side_effect=[
        httpx.Response(429, headers={"retry-after": "3"}),
        httpx.Response(200, json={"mario": ["OldLeak"]}),
    ])
    respx.get(f"{API}/breaches").respond(200, json=CATALOG)

    found = BreachExposure().collect(_ctx(tmp_path))
    assert slept == [3.0]
    assert [f.key for f in found] == ["acme.com:OldLeak"]


@respx.mock
def test_429_twice_raises(tmp_path, monkeypatch):
    monkeypatch.setattr(breach_mod.time, "sleep", lambda s: None)
    route = respx.get(f"{API}/breacheddomain/acme.com").respond(429, headers={"retry-after": "1"})
    with pytest.raises(RuntimeError, match="rate limit"):
        BreachExposure().collect(_ctx(tmp_path))
    assert route.call_count == 2


@respx.mock
def test_only_verified_domains_are_queried(tmp_path):
    a = respx.get(f"{API}/breacheddomain/acme.com").respond(404)
    other = respx.get(f"{API}/breacheddomain/other.com").respond(404)
    ctx = _ctx(tmp_path)
    ctx.config.domains.append("other.com")   # declared but not verified
    BreachExposure().collect(ctx)
    assert a.called and not other.called


@respx.mock
def test_unknown_breach_in_catalog_defaults_to_medium(tmp_path):
    respx.get(f"{API}/breacheddomain/acme.com").respond(200, json={"x": ["Mystery"]})
    respx.get(f"{API}/breaches").respond(200, json=CATALOG)
    [f] = BreachExposure().collect(_ctx(tmp_path))
    assert f.severity == Severity.MEDIUM
    assert f.key == "acme.com:Mystery"
