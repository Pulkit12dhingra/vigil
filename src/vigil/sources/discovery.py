"""Phase 3 asset discovery: passive subdomain enumeration via subfinder.

This source performs OSINT only. subfinder queries public data (certificate
transparency logs, passive DNS, search engines, and the like) and never sends
traffic to the target domains themselves. It therefore only needs to know which
domains the user has verified they own; the actual scope gate still lives in
scan.py, but we add a second guarantee here: a host is returned only when it is,
or sits under, one of the queried domains, so a buggy or hostile upstream feed
can never make us hand an out-of-scope host to the rest of the pipeline.

Vigil invokes subfinder as a subprocess through `tooling`; tests monkeypatch
`vigil.tooling.run_jsonl` / `vigil.tooling.have` so the suite never shells out.
"""

from __future__ import annotations

import httpx

from .. import tooling

# subfinder emits roughly one JSON object per line; 120s is plenty for a handful
# of domains over passive sources.
DISCOVERY_TIMEOUT = 120


class Discovery:
    """Enumerate subdomains of verified domains with subfinder (passive)."""

    name = "discovery"
    description = "Passive subdomain discovery via subfinder (OSINT only)"

    def available(self) -> bool:
        """True when the subfinder binary is on PATH."""
        return tooling.have("subfinder")

    def discover(self, domains: list[str], http: httpx.Client | None) -> list[tuple[str, str]]:
        """Return (host, parent_domain) pairs for subdomains of `domains`.

        `http` is accepted for interface symmetry with the other sources but is
        unused: subfinder does its own networking.

        Per-domain errors are tolerated as long as some domain succeeds; if every
        domain raises ToolError, the last error is re-raised so scan.py records it.
        """
        # host -> parent; first parent to claim a host wins (dedupe across domains).
        found: dict[str, str] = {}
        last_error: tooling.ToolError | None = None
        any_success = False

        for domain in domains:
            domain = domain.lower().strip().rstrip(".")
            if not domain:
                continue
            try:
                rows = tooling.run_jsonl(
                    ["subfinder", "-silent", "-json", "-d", domain],
                    timeout=DISCOVERY_TIMEOUT,
                )
            except tooling.ToolError as exc:
                # Tolerate one domain failing; remember it in case all fail.
                last_error = exc
                continue
            any_success = True

            for row in rows:
                raw = row.get("host") or row.get("subdomain")
                if not isinstance(raw, str):
                    continue
                host = raw.lower().strip().rstrip(".")
                if not host:
                    continue
                # Scope guarantee at the source: only the queried domain itself or
                # a subdomain of it. Anything else (e.g. "evil.com") is dropped.
                if host != domain and not host.endswith("." + domain):
                    continue
                found.setdefault(host, domain)

        # Every domain failed: surface the problem rather than silently returning [].
        if not any_success and last_error is not None:
            raise last_error

        return sorted(found.items())
