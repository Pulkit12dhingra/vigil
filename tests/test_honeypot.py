"""Offline, localhost-only tests for the honeypot decoy server."""

from __future__ import annotations

import threading

import httpx
import pytest

from vigil.sensor.events import HitEvent
from vigil.sensor.honeypot import DECOYS, serve

_TIMEOUT = 2.0


@pytest.fixture()
def server():
    """Start a honeypot on an ephemeral localhost port; yield (base_url, events)."""
    events: list[HitEvent] = []
    srv = serve("127.0.0.1", 0, events.append)
    port = srv.server_address[1]
    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{port}", events
    finally:
        srv.shutdown()
        srv.server_close()
        thread.join(timeout=_TIMEOUT)


def test_get_env_is_recorded(server):
    base, events = server
    resp = httpx.get(
        f"{base}/.env",
        headers={"User-Agent": "nuclei/3.0"},
        timeout=_TIMEOUT,
    )
    assert resp.status_code == 200

    assert len(events) == 1
    ev = events[0]
    assert ev.kind == "honeypot"
    assert ev.method == "GET"
    assert ev.path == "/.env"
    assert ev.user_agent == "nuclei/3.0"
    assert ev.ip  # populated (127.0.0.1)


def test_x_forwarded_for_used_as_ip(server):
    base, events = server
    resp = httpx.get(
        f"{base}/",
        headers={"X-Forwarded-For": "203.0.113.7, 10.0.0.1"},
        timeout=_TIMEOUT,
    )
    assert resp.status_code == 200
    assert events[-1].ip == "203.0.113.7"


def test_post_body_is_captured_and_truncated(server):
    base, events = server
    big = "A" * 5000
    resp = httpx.post(f"{base}/wp-login.php", content=big, timeout=_TIMEOUT)
    assert resp.status_code == 200

    ev = events[-1]
    assert ev.method == "POST"
    assert len(ev.body_preview) == 2048
    assert set(ev.body_preview) == {"A"}


def test_unknown_path_returns_404_but_is_recorded(server):
    base, events = server
    resp = httpx.get(f"{base}/nope/not-a-decoy", timeout=_TIMEOUT)
    assert resp.status_code == 404

    assert events[-1].path == "/nope/not-a-decoy"
    assert events[-1].kind == "honeypot"


def test_env_bait_contains_no_realistic_secret(server):
    base, _ = server
    resp = httpx.get(f"{base}/.env", timeout=_TIMEOUT)
    body = resp.text
    # The decoy password is the obvious fake placeholder, nothing credential-like.
    assert "DB_PASSWORD=honeypot-decoy" in body
    assert "decoy" in DECOYS["/.env"][1]


def test_raising_sink_does_not_crash_server():
    def boom(_ev: HitEvent) -> None:
        raise RuntimeError("sink is down")

    srv = serve("127.0.0.1", 0, boom)
    port = srv.server_address[1]
    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()
    try:
        base = f"http://127.0.0.1:{port}"
        first = httpx.get(f"{base}/admin", timeout=_TIMEOUT)
        assert first.status_code == 200
        # A later request still succeeds: the raising sink did not take the server down.
        second = httpx.get(f"{base}/phpmyadmin", timeout=_TIMEOUT)
        assert second.status_code == 200
    finally:
        srv.shutdown()
        srv.server_close()
        thread.join(timeout=_TIMEOUT)
