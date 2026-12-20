"""CLI smoke tests with typer's CliRunner."""

from __future__ import annotations

import pytest
from typer.testing import CliRunner

from vigil.cli import app
from vigil.state import State

runner = CliRunner()


@pytest.fixture(autouse=True)
def state_dir(tmp_path, monkeypatch):
    d = tmp_path / "state"
    monkeypatch.setenv("VIGIL_STATE_DIR", str(d))
    return d


def test_init_writes_file_and_refuses_overwrite(tmp_path):
    cfg = tmp_path / "vigil.yaml"
    r = runner.invoke(app, ["init", "--config", str(cfg)])
    assert r.exit_code == 0, r.output
    assert cfg.exists() and "domains:" in cfg.read_text()

    cfg.write_text("organization: mine\ndomains: [mine.com]\n")
    r = runner.invoke(app, ["init", "--config", str(cfg)])
    assert r.exit_code == 1
    assert "already exists" in r.output
    assert cfg.read_text().startswith("organization: mine")


def test_audit_ok_on_fresh_state(tmp_path, state_dir):
    cfg = tmp_path / "vigil.yaml"
    runner.invoke(app, ["init", "--config", str(cfg)])
    r = runner.invoke(app, ["audit", "--config", str(cfg)])
    assert r.exit_code == 0, r.output
    assert "intact" in r.output
    assert (state_dir / "vigil.db").exists()


def test_audit_fails_after_tampering(tmp_path, state_dir):
    cfg = tmp_path / "vigil.yaml"
    runner.invoke(app, ["init", "--config", str(cfg)])
    s = State(state_dir)
    s.audit("source.run", "x", {"n": 1})
    s.db.execute("UPDATE audit SET target='y'")
    s.db.commit()
    r = runner.invoke(app, ["audit", "--config", str(cfg)])
    assert r.exit_code == 1
    assert "tampered" in r.output
