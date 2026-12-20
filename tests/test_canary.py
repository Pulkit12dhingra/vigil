"""CanaryStore: minting, persistence and matching (offline, tmp_path)."""

from __future__ import annotations

from pathlib import Path

from vigil.sensor.canary import CanaryStore


def _store(tmp_path: Path) -> CanaryStore:
    return CanaryStore(tmp_path / "canaries.json")


def test_mint_returns_full_record(tmp_path):
    store = _store(tmp_path)
    rec = store.mint("fake-aws-creds")

    assert rec["label"] == "fake-aws-creds"
    assert rec["id"]
    assert rec["token"] == rec["id"]
    assert rec["url_path"] == f"/canary/{rec['id']}"
    assert rec["created_at"]  # UTC ISO timestamp


def test_mint_persists_across_instances(tmp_path):
    path = tmp_path / "canaries.json"
    rec = CanaryStore(path).mint("decoy-config")

    # A second store on the same path sees the minted token.
    reloaded = CanaryStore(path)
    ids = [c["id"] for c in reloaded.all()]
    assert rec["id"] in ids
    assert reloaded.match(rec["id"]) == rec["id"]


def test_same_label_gets_distinct_tokens(tmp_path):
    store = _store(tmp_path)
    a = store.mint("db-password")
    b = store.mint("db-password")

    assert a["id"] != b["id"]
    assert a["label"] == b["label"] == "db-password"
    assert len(store.all()) == 2


def test_match_in_path_and_in_longer_string(tmp_path):
    store = _store(tmp_path)
    rec = store.mint("planted")
    token = rec["token"]

    # Hit on the plantable URL path.
    assert store.match(f"/canary/{token}") == rec["id"]
    # Token embedded in a larger body / value.
    assert store.match(f"AWS_SECRET_ACCESS_KEY={token}  # do not commit") == rec["id"]


def test_match_unknown_returns_none(tmp_path):
    store = _store(tmp_path)
    store.mint("something")

    assert store.match("/canary/not-a-real-token") is None
    assert store.match("") is None
    assert store.match("nothing suspicious here") is None


def test_corrupt_json_is_tolerated(tmp_path):
    path = tmp_path / "canaries.json"
    path.write_text("{not valid json at all", encoding="utf-8")

    store = CanaryStore(path)  # must not raise
    assert store.all() == []
    assert store.match("anything") is None

    # Still usable afterwards: minting overwrites the broken file cleanly.
    rec = store.mint("recovered")
    assert CanaryStore(path).match(rec["id"]) == rec["id"]


def test_missing_file_starts_empty(tmp_path):
    store = CanaryStore(tmp_path / "does-not-exist.json")
    assert store.all() == []
    assert store.match("x") is None
