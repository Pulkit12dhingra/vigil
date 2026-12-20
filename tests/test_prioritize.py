"""Offline tests for the LLM prioritisation layer (Anthropic API mocked)."""

from __future__ import annotations

import json

import httpx
import pytest
import respx

from vigil.config import PrioritizeConfig
from vigil.models import Finding, Severity
from vigil.prioritize import API_URL, prioritize


def _findings(n=3):
    return [
        Finding(source="kev-exposure", key=f"k{i}", severity=Severity.HIGH,
                title=f"CVE-{i}", asset="acme.com", detail=f"detail {i}")
        for i in range(n)
    ]


def _api_response(ranked, summary="The picture."):
    body = {"summary": summary, "ranked": ranked}
    return httpx.Response(200, json={"content": [{"type": "text", "text": json.dumps(body)}]})


def _cfg(**kw):
    base = dict(enabled=True, api_key="sk-test", model="claude-sonnet-5-5", top_n=5)
    base.update(kw)
    return PrioritizeConfig(**base)


def test_disabled_returns_none():
    with httpx.Client() as http:
        assert prioritize(_findings(), _cfg(enabled=False), http) is None


def test_no_api_key_returns_none():
    with httpx.Client() as http:
        assert prioritize(_findings(), _cfg(api_key=""), http) is None


def test_no_findings_returns_none():
    with httpx.Client() as http:
        assert prioritize([], _cfg(), http) is None


@respx.mock
def test_happy_path_ranks_and_maps_back():
    route = respx.post(API_URL).mock(return_value=_api_response(
        [{"index": 2, "rationale": "most exposed"},
         {"index": 0, "rationale": "ransomware linked"}]))
    with httpx.Client() as http:
        res = prioritize(_findings(3), _cfg(), http)
    assert res is not None
    assert res.summary == "The picture."
    assert [p.finding.key for p in res.ranked] == ["k2", "k0"]
    assert res.ranked[0].rationale == "most exposed"
    # The request carried the key, version header and model.
    req = route.calls.last.request
    assert req.headers["x-api-key"] == "sk-test"
    assert req.headers["anthropic-version"]
    assert json.loads(req.content)["model"] == "claude-sonnet-5-5"


@respx.mock
def test_top_n_caps_results():
    ranked = [{"index": i, "rationale": f"r{i}"} for i in range(5)]
    respx.post(API_URL).mock(return_value=_api_response(ranked))
    with httpx.Client() as http:
        res = prioritize(_findings(5), _cfg(top_n=2), http)
    assert len(res.ranked) == 2


@respx.mock
def test_out_of_range_index_is_skipped():
    respx.post(API_URL).mock(return_value=_api_response(
        [{"index": 99, "rationale": "nope"}, {"index": 1, "rationale": "ok"}]))
    with httpx.Client() as http:
        res = prioritize(_findings(3), _cfg(), http)
    assert [p.finding.key for p in res.ranked] == ["k1"]


@respx.mock
def test_fenced_json_is_parsed():
    fenced = "```json\n" + json.dumps({"summary": "s", "ranked": [{"index": 0, "rationale": "a"}]}) + "\n```"
    respx.post(API_URL).mock(return_value=httpx.Response(
        200, json={"content": [{"type": "text", "text": fenced}]}))
    with httpx.Client() as http:
        res = prioritize(_findings(2), _cfg(), http)
    assert res.ranked[0].finding.key == "k0"


@respx.mock
def test_api_error_degrades_to_none():
    respx.post(API_URL).mock(return_value=httpx.Response(500))
    with httpx.Client() as http:
        assert prioritize(_findings(), _cfg(), http) is None


@respx.mock
def test_garbage_body_degrades_to_none():
    respx.post(API_URL).mock(return_value=httpx.Response(
        200, json={"content": [{"type": "text", "text": "not json at all"}]}))
    with httpx.Client() as http:
        assert prioritize(_findings(), _cfg(), http) is None
