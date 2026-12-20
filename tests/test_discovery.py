"""Offline tests for the passive discovery source.

We monkeypatch `vigil.tooling.run_jsonl` and `vigil.tooling.have` so the suite
never shells out to subfinder.
"""

from __future__ import annotations

import httpx
import pytest

from vigil import tooling
from vigil.sources.discovery import Discovery


def test_available_reflects_have(monkeypatch):
    monkeypatch.setattr(tooling, "have", lambda binary: binary == "subfinder")
    assert Discovery().available() is True

    monkeypatch.setattr(tooling, "have", lambda binary: False)
    assert Discovery().available() is False


def test_discover_returns_host_parent_pairs(monkeypatch):
    rows = [
        {"host": "api.example.com", "input": "example.com", "source": "crtsh"},
        {"host": "www.example.com", "input": "example.com", "source": "crtsh"},
    ]
    monkeypatch.setattr(tooling, "run_jsonl", lambda argv, timeout: rows)

    with httpx.Client() as http:
        pairs = Discovery().discover(["example.com"], http)

    assert pairs == [
        ("api.example.com", "example.com"),
        ("www.example.com", "example.com"),
    ]


def test_discover_drops_out_of_domain_hosts(monkeypatch):
    # A buggy or hostile feed returns a host outside the queried domain.
    rows = [
        {"host": "api.example.com", "input": "example.com"},
        {"host": "evil.com", "input": "example.com"},
        {"host": "example.com.evil.com", "input": "example.com"},  # suffix trick
    ]
    monkeypatch.setattr(tooling, "run_jsonl", lambda argv, timeout: rows)

    pairs = Discovery().discover(["example.com"], None)

    assert pairs == [("api.example.com", "example.com")]


def test_discover_dedupes_across_domains(monkeypatch):
    responses = {
        "example.com": [{"host": "shared.example.com"}],
        # Second domain legitimately also returns a host under example.com
        # (passive sources overlap); first parent to claim it wins.
        "other.com": [
            {"host": "shared.example.com"},
            {"host": "api.other.com"},
        ],
    }

    def fake_run(argv, timeout):
        domain = argv[argv.index("-d") + 1]
        return responses[domain]

    monkeypatch.setattr(tooling, "run_jsonl", fake_run)

    pairs = Discovery().discover(["example.com", "other.com"], None)

    assert pairs == [
        ("api.other.com", "other.com"),
        ("shared.example.com", "example.com"),  # first parent wins
    ]


def test_discover_normalises_trailing_dot_and_case(monkeypatch):
    rows = [
        {"host": "API.Example.com."},            # uppercase + trailing dot
        {"subdomain": "WWW.example.com"},        # fallback key, uppercase
    ]
    monkeypatch.setattr(tooling, "run_jsonl", lambda argv, timeout: rows)

    pairs = Discovery().discover(["example.com"], None)

    assert pairs == [
        ("api.example.com", "example.com"),
        ("www.example.com", "example.com"),
    ]


def test_discover_tolerates_per_domain_error(monkeypatch):
    def fake_run(argv, timeout):
        domain = argv[argv.index("-d") + 1]
        if domain == "broken.com":
            raise tooling.ToolError("subfinder failed: boom")
        return [{"host": "api.example.com"}]

    monkeypatch.setattr(tooling, "run_jsonl", fake_run)

    pairs = Discovery().discover(["broken.com", "example.com"], None)

    assert pairs == [("api.example.com", "example.com")]


def test_discover_reraises_when_all_domains_fail(monkeypatch):
    def fake_run(argv, timeout):
        raise tooling.ToolError("subfinder failed: boom")

    monkeypatch.setattr(tooling, "run_jsonl", fake_run)

    with pytest.raises(tooling.ToolError):
        Discovery().discover(["a.com", "b.com"], None)
