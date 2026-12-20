"""Offline tests for the active exposure source (nuclei subprocess mocked).

We monkeypatch `vigil.tooling.have` and `vigil.tooling.run_jsonl` so the suite
never shells out to nuclei. A recording fake captures the argv it was called
with, so we can assert on the command line Exposure builds.
"""

from __future__ import annotations

import pytest

from vigil import tooling
from vigil.models import Severity
from vigil.sources.exposure import Exposure


class _Recorder:
    """A run_jsonl stand-in: returns canned rows and records the argv/kwargs."""

    def __init__(self, rows):
        self.rows = rows
        self.calls: list[tuple[list[str], dict]] = []

    def __call__(self, argv, timeout, input_text=None):
        self.calls.append((argv, {"timeout": timeout, "input_text": input_text}))
        return self.rows


def _result(template_id="tech-detect", name="Technology Detect", severity="high",
            host="api.example.com", matched_at="https://api.example.com:443/x",
            description="A thing was found.", reference=None, type_="http"):
    info = {"name": name, "severity": severity, "description": description}
    if reference is not None:
        info["reference"] = reference
    return {
        "template-id": template_id,
        "info": info,
        "host": host,
        "matched-at": matched_at,
        "type": type_,
    }


# --- available() ----------------------------------------------------------

def test_available_reflects_have(monkeypatch):
    monkeypatch.setattr(tooling, "have", lambda b: True)
    assert Exposure().available() is True
    monkeypatch.setattr(tooling, "have", lambda b: False)
    assert Exposure().available() is False


# --- empty targets short-circuits -----------------------------------------

def test_empty_targets_returns_empty_and_does_not_run(monkeypatch):
    rec = _Recorder([])
    monkeypatch.setattr(tooling, "run_jsonl", rec)
    assert Exposure().scan([], http=None) == []
    assert rec.calls == []  # run_jsonl must NOT be called


# --- argv construction -----------------------------------------------------

def test_argv_contains_no_interactsh_and_one_target_per_host(monkeypatch):
    rec = _Recorder([])
    monkeypatch.setattr(tooling, "run_jsonl", rec)
    hosts = ["a.example.com", "b.example.com", "c.example.com"]
    Exposure().scan(hosts, http=None)

    assert len(rec.calls) == 1
    argv, kwargs = rec.calls[0]
    assert argv[0] == "nuclei"
    assert "-no-interactsh" in argv       # safety: no out-of-band callback server
    assert "-jsonl" in argv
    # One -target pair per host, in order.
    targets = [argv[i + 1] for i, a in enumerate(argv) if a == "-target"]
    assert targets == hosts
    assert kwargs["timeout"] == 600


# --- severity mapping ------------------------------------------------------

@pytest.mark.parametrize("sev_in,expected", [
    ("critical", Severity.CRITICAL),
    ("CRITICAL", Severity.CRITICAL),
    ("high", Severity.HIGH),
    ("medium", Severity.MEDIUM),
    ("low", Severity.LOW),
    ("info", Severity.INFO),
    ("bogus", Severity.INFO),      # unknown -> INFO
])
def test_severity_mapping(monkeypatch, sev_in, expected):
    monkeypatch.setattr(tooling, "run_jsonl",
                        _Recorder([_result(severity=sev_in)]))
    f = Exposure().scan(["api.example.com"], http=None)[0]
    assert f.severity == expected


def test_missing_severity_defaults_to_info(monkeypatch):
    row = _result()
    del row["info"]["severity"]
    monkeypatch.setattr(tooling, "run_jsonl", _Recorder([row]))
    f = Exposure().scan(["api.example.com"], http=None)[0]
    assert f.severity == Severity.INFO


def test_missing_info_block_defaults_to_info(monkeypatch):
    row = {"template-id": "t", "host": "api.example.com"}  # no info at all
    monkeypatch.setattr(tooling, "run_jsonl", _Recorder([row]))
    f = Exposure().scan(["api.example.com"], http=None)[0]
    assert f.severity == Severity.INFO


# --- host derivation -------------------------------------------------------

def test_host_prefers_host_field(monkeypatch):
    row = _result(host="API.Example.com", matched_at="https://other.example.com/x")
    monkeypatch.setattr(tooling, "run_jsonl", _Recorder([row]))
    f = Exposure().scan(["api.example.com"], http=None)[0]
    assert f.asset == "api.example.com"  # lowercased


def test_host_derived_from_matched_at_when_host_absent(monkeypatch):
    row = _result(matched_at="https://Api.Example.com:8443/path?q=1")
    del row["host"]
    monkeypatch.setattr(tooling, "run_jsonl", _Recorder([row]))
    f = Exposure().scan(["api.example.com"], http=None)[0]
    # scheme, port and path stripped; lowercased.
    assert f.asset == "api.example.com"


def test_result_with_no_derivable_host_is_skipped(monkeypatch):
    row = {"template-id": "t", "info": {"severity": "high"}}  # no host, no matched-at
    monkeypatch.setattr(tooling, "run_jsonl", _Recorder([row]))
    assert Exposure().scan(["api.example.com"], http=None) == []


# --- key format ------------------------------------------------------------

def test_key_format(monkeypatch):
    monkeypatch.setattr(tooling, "run_jsonl",
                        _Recorder([_result(template_id="cve-2024-1234", host="api.example.com")]))
    f = Exposure().scan(["api.example.com"], http=None)[0]
    assert f.key == "api.example.com:cve-2024-1234"


def test_key_falls_back_to_name_then_finding(monkeypatch):
    # No template-id -> use info.name.
    row = _result(host="api.example.com", name="Panel Exposed")
    del row["template-id"]
    monkeypatch.setattr(tooling, "run_jsonl", _Recorder([row]))
    f = Exposure().scan(["api.example.com"], http=None)[0]
    assert f.key == "api.example.com:Panel Exposed"

    # No template-id and no name -> "finding".
    row2 = {"host": "api.example.com", "info": {"severity": "low"}}
    monkeypatch.setattr(tooling, "run_jsonl", _Recorder([row2]))
    f2 = Exposure().scan(["api.example.com"], http=None)[0]
    assert f2.key == "api.example.com:finding"


# --- url preference: reference > matched-at > fallback --------------------

def test_url_prefers_reference(monkeypatch):
    row = _result(reference=["https://ref.example/advisory", "https://ref.example/2"])
    monkeypatch.setattr(tooling, "run_jsonl", _Recorder([row]))
    f = Exposure().scan(["api.example.com"], http=None)[0]
    assert f.url == "https://ref.example/advisory"


def test_url_falls_back_to_matched_at(monkeypatch):
    row = _result(reference=None, matched_at="https://api.example.com:443/x")
    monkeypatch.setattr(tooling, "run_jsonl", _Recorder([row]))
    f = Exposure().scan(["api.example.com"], http=None)[0]
    assert f.url == "https://api.example.com:443/x"


def test_url_falls_back_to_host_when_nothing_else(monkeypatch):
    row = _result(reference=None, matched_at="", host="api.example.com")
    monkeypatch.setattr(tooling, "run_jsonl", _Recorder([row]))
    f = Exposure().scan(["api.example.com"], http=None)[0]
    assert f.url == "https://api.example.com"


# --- detail content --------------------------------------------------------

def test_detail_is_plain_english(monkeypatch):
    row = _result(name="Exposed Panel", severity="high",
                  matched_at="https://api.example.com/panel",
                  description="An admin panel is publicly reachable.")
    monkeypatch.setattr(tooling, "run_jsonl", _Recorder([row]))
    f = Exposure().scan(["api.example.com"], http=None)[0]
    assert "Exposed Panel" in f.detail
    assert "high" in f.detail
    assert "https://api.example.com/panel" in f.detail
    assert "An admin panel is publicly reachable." in f.detail
    assert "re-run scan to validate the fix" in f.detail
    assert f.title == "Exposed Panel on api.example.com"


# --- dedupe ----------------------------------------------------------------

def test_identical_keys_deduped(monkeypatch):
    rows = [
        _result(template_id="dup", host="api.example.com"),
        _result(template_id="dup", host="api.example.com"),  # same key
        _result(template_id="other", host="api.example.com"),
    ]
    monkeypatch.setattr(tooling, "run_jsonl", _Recorder(rows))
    found = Exposure().scan(["api.example.com"], http=None)
    keys = sorted(f.key for f in found)
    assert keys == ["api.example.com:dup", "api.example.com:other"]


# --- ToolError propagates --------------------------------------------------

def test_tool_error_propagates(monkeypatch):
    def boom(argv, timeout, input_text=None):
        raise tooling.ToolError("nuclei failed: boom")
    monkeypatch.setattr(tooling, "run_jsonl", boom)
    with pytest.raises(tooling.ToolError):
        Exposure().scan(["api.example.com"], http=None)
