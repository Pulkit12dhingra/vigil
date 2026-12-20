"""Honeypot (decoy) HTTP server for the Vigil deception sensor (Phase 4).

This is a DEFENSIVE component. It serves only FAKE, static bait and records who
touches it as a :class:`~vigil.sensor.events.HitEvent`. Nothing legitimate ever
links to these paths, so any visitor is already suspicious.

Security properties, by construction:
  * It NEVER serves real data. Every response here is a hardcoded decoy with
    obviously fake placeholder values (e.g. ``DB_PASSWORD=honeypot-decoy``).
  * It NEVER executes, evaluates, interpolates or reflects anything from the
    request. The request is only read, turned into a HitEvent, and handed to a
    sink; the response bytes never depend on request content.
  * It reads at most 2 KiB of a request body and never writes request data to
    disk itself. Persisting a HitEvent (and deciding what is safe to keep) is
    entirely the sink's responsibility.
  * It binds to whatever host/port the caller passes. Nothing is hardcoded to
    0.0.0.0; the caller chooses the exposure.
"""

from __future__ import annotations

import logging
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Callable
from urllib.parse import urlsplit

from vigil.sensor.events import HitEvent

__all__ = ["Sink", "DECOYS", "make_handler", "serve", "run"]

logger = logging.getLogger(__name__)

# A sink receives each recorded hit. It decides what (if anything) to persist.
Sink = Callable[[HitEvent], None]

# Only read this many bytes of a request body. Decoys never need more, and a
# bounded read keeps a flood of large bodies from exhausting memory.
_MAX_BODY = 2048

# Which request headers we bother to capture (lowercased). A small, fixed set:
# enough to fingerprint a scanner, nothing that bloats stored events.
_KEEP_HEADERS = ("user-agent", "referer", "x-forwarded-for", "host")

# Decoy bait. Every value is deliberately, unmistakably fake. Keys map a path to
# a (content_type, body) pair. These are static and never touch request input.
DECOYS: dict[str, tuple[str, str]] = {
    "/": (
        "text/html",
        "<!doctype html><html><head><title>Welcome</title></head>"
        "<body><h1>It works!</h1><p>Default web server page.</p></body></html>",
    ),
    "/.env": (
        "text/plain",
        # OBVIOUSLY FAKE placeholders only. Never anything resembling a real secret.
        "APP_ENV=production\n"
        "DB_HOST=127.0.0.1\n"
        "DB_USER=admin\n"
        "DB_PASSWORD=honeypot-decoy\n"
        "SECRET_KEY=this-is-a-decoy-not-a-real-secret\n"
        "API_TOKEN=decoy-token-do-not-use\n",
    ),
    "/wp-login.php": (
        "text/html",
        "<!doctype html><html><head><title>Log In &lsaquo; WordPress</title></head>"
        "<body><form method='post' action='wp-login.php'>"
        "<label>Username<input type='text' name='log'></label>"
        "<label>Password<input type='password' name='pwd'></label>"
        "<button type='submit'>Log In</button></form></body></html>",
    ),
    "/admin": (
        "text/html",
        "<!doctype html><html><head><title>Admin Login</title></head>"
        "<body><h1>Administration</h1><form method='post'>"
        "<input type='text' name='username' placeholder='Username'>"
        "<input type='password' name='password' placeholder='Password'>"
        "<button type='submit'>Sign in</button></form></body></html>",
    ),
    "/.git/config": (
        "text/plain",
        "[core]\n"
        "\trepositoryformatversion = 0\n"
        "\tfilemode = true\n"
        "\tbare = false\n"
        '[remote "origin"]\n'
        "\turl = https://example.invalid/decoy/repo.git\n"
        "\tfetch = +refs/heads/*:refs/remotes/origin/*\n",
    ),
    "/api": (
        "application/json",
        '{"error":"unauthorized"}',
    ),
    "/api/v1/users": (
        "application/json",
        '{"error":"unauthorized"}',
    ),
    "/phpmyadmin": (
        "text/html",
        "<!doctype html><html><head><title>phpMyAdmin</title></head>"
        "<body><h1>phpMyAdmin</h1><form method='post'>"
        "<input type='text' name='pma_username' placeholder='Username'>"
        "<input type='password' name='pma_password' placeholder='Password'>"
        "<button type='submit'>Go</button></form></body></html>",
    ),
}

# Tiny generic 404 body for anything that is not a known decoy.
_NOT_FOUND = ("text/html", "<!doctype html><html><body><h1>404 Not Found</h1></body></html>")


def make_handler(sink: Sink) -> type[BaseHTTPRequestHandler]:
    """Build a request handler class that records every hit to ``sink`` and
    replies with static decoy bait."""

    class _HoneypotHandler(BaseHTTPRequestHandler):
        # Advertise nothing interesting / real.
        server_version = "nginx"
        sys_version = ""

        # --- recording -------------------------------------------------------

        def _client_ip(self) -> str:
            # A sensor often sits behind a proxy, so prefer the first entry of
            # X-Forwarded-For when present. This value is attacker-controlled;
            # it is recorded as data only, never trusted for access decisions.
            xff = self.headers.get("x-forwarded-for")
            if xff:
                first = xff.split(",")[0].strip()
                if first:
                    return first
            return self.client_address[0] if self.client_address else ""

        def _read_body_preview(self) -> str:
            try:
                length = int(self.headers.get("content-length", "") or 0)
            except (TypeError, ValueError):
                length = 0
            if length <= 0:
                return ""
            try:
                raw = self.rfile.read(min(length, _MAX_BODY))
            except Exception:  # noqa: BLE001 - a broken client must not crash us
                return ""
            return raw.decode("utf-8", errors="replace")

        def _build_event(self) -> HitEvent:
            split = urlsplit(self.path)
            headers = {
                h: self.headers[h]
                for h in _KEEP_HEADERS
                if self.headers.get(h) is not None
            }
            return HitEvent.now(
                ip=self._client_ip(),
                method=self.command,
                path=split.path,
                query=split.query,
                user_agent=self.headers.get("user-agent", "") or "",
                headers=headers,
                body_preview=self._read_body_preview(),
                kind="honeypot",
            )

        def _record(self) -> HitEvent:
            event = self._build_event()
            try:
                sink(event)
            except Exception:  # noqa: BLE001 - a slow/raising sink must never crash the server
                # Keep it quiet; this is expected to be noisy in the field.
                logger.debug("honeypot sink raised for %s %s", event.method, event.path)
            return event

        # --- responding ------------------------------------------------------

        def _respond(self, event: HitEvent, *, head_only: bool = False) -> None:
            content_type, body = DECOYS.get(event.path, _NOT_FOUND)
            status = 200 if event.path in DECOYS else 404
            payload = body.encode("utf-8")
            try:
                self.send_response(status)
                self.send_header("Content-Type", content_type)
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                if not head_only:
                    self.wfile.write(payload)
            except Exception:  # noqa: BLE001 - client may have hung up
                logger.debug("honeypot failed to write response for %s", event.path)

        def _handle(self, *, head_only: bool = False) -> None:
            event = self._record()
            self._respond(event, head_only=head_only)

        def do_GET(self) -> None:  # noqa: N802
            self._handle()

        def do_POST(self) -> None:  # noqa: N802
            self._handle()

        def do_PUT(self) -> None:  # noqa: N802
            self._handle()

        def do_DELETE(self) -> None:  # noqa: N802
            self._handle()

        def do_OPTIONS(self) -> None:  # noqa: N802
            self._handle()

        def do_HEAD(self) -> None:  # noqa: N802
            self._handle(head_only=True)

        # Keep stdout clean; route the stock access log to our logger at debug.
        def log_message(self, format: str, *args) -> None:  # noqa: A002
            logger.debug("honeypot %s - " + format, self.address_string(), *args)

    return _HoneypotHandler


def serve(host: str, port: int, sink: Sink) -> ThreadingHTTPServer:
    """Create (but do not start) a threading HTTP honeypot server.

    The caller decides how to run it: call ``server.serve_forever()`` directly
    (blocking) or from a thread. Pass port ``0`` to bind an ephemeral port and
    read the chosen port from ``server.server_address[1]``.
    """
    return ThreadingHTTPServer((host, port), make_handler(sink))


def run(host: str, port: int, sink: Sink) -> None:
    """Create and run the honeypot server, blocking until shutdown. For CLI use."""
    serve(host, port, sink).serve_forever()
