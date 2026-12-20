"""State: deduplicated findings and a tamper-evident audit chain."""

from __future__ import annotations

from vigil.models import Finding, Severity
from vigil.state import State


def _f(key: str, source: str = "test") -> Finding:
    return Finding(source=source, key=key, severity=Severity.LOW,
                   title=f"t {key}", asset="acme.com")


def test_record_returns_only_new(tmp_path):
    s = State(tmp_path / ".vigil")
    assert [f.key for f in s.record([_f("a"), _f("b")])] == ["a", "b"]
    assert [f.key for f in s.record([_f("a"), _f("b"), _f("c")])] == ["c"]
    assert s.record([_f("a"), _f("c")]) == []
    # same key from a different source is a different fact
    assert [f.source for f in s.record([_f("a", source="other")])] == ["other"]


def test_record_persists_across_instances(tmp_path):
    State(tmp_path / ".vigil").record([_f("a")])
    assert State(tmp_path / ".vigil").record([_f("a")]) == []


def test_audit_chain_verifies(tmp_path):
    s = State(tmp_path / ".vigil")
    assert s.verify_audit()                     # empty log is intact
    for i in range(5):
        s.audit("source.run", f"src{i}", {"findings": i})
    assert s.verify_audit()


def test_tampered_audit_row_detected(tmp_path):
    s = State(tmp_path / ".vigil")
    for i in range(3):
        s.audit("source.run", f"src{i}", {"findings": i})
    s.db.execute("UPDATE audit SET data=? WHERE id=2", ('{"findings": 999}',))
    s.db.commit()
    assert not s.verify_audit()


def test_deleted_audit_row_detected(tmp_path):
    s = State(tmp_path / ".vigil")
    for i in range(3):
        s.audit("source.run", f"src{i}")
    s.db.execute("DELETE FROM audit WHERE id=2")
    s.db.commit()
    assert not s.verify_audit()
