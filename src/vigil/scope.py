"""Scope guard: nothing runs against a domain until its owner has proven control of it.

This is core, not a plugin. Every source receives only `ScopeGuard.verified()`
domains, and anything acting on a domain must call `require()` first.

Proof of control (either one):
  * DNS TXT record   _vigil.<domain>   "vigil-verify=<token>"
  * HTTPS file       https://<domain>/.well-known/vigil-verify.txt  containing <token>

A verification is trusted for VERIFY_TTL and then checked again, so a domain
that changes hands drops out of scope on its own.
"""

from __future__ import annotations

import secrets
from datetime import datetime, timedelta, timezone

import dns.resolver
import httpx

from .state import State

VERIFY_TTL = timedelta(days=7)
TXT_PREFIX = "vigil-verify="


class ScopeError(PermissionError):
    """Raised when an action targets a domain that is not verified."""


class ScopeGuard:
    def __init__(self, domains: list[str], state: State):
        self.domains = domains
        self.state = state

    # --- instructions for the owner ------------------------------------
    def token(self, domain: str) -> str:
        self._declared(domain)
        row = self.state.scope_row(domain)
        if row is None:
            self.state.set_token(domain, secrets.token_hex(16))
            row = self.state.scope_row(domain)
        return row["token"]

    def instructions(self, domain: str) -> str:
        t = self.token(domain)
        return (
            f"{domain}\n"
            f"  Option A, DNS TXT:  _vigil.{domain}  \"{TXT_PREFIX}{t}\"\n"
            f"  Option B, file:     https://{domain}/.well-known/vigil-verify.txt  containing  {t}"
        )

    # --- verification ----------------------------------------------------
    def verify(self, domain: str) -> str | None:
        """Check proof of control now. Returns the method that passed, or None."""
        t = self.token(domain)
        method = None
        if self._check_dns(domain, t):
            method = "dns-txt"
        elif self._check_wellknown(domain, t):
            method = "well-known"
        if method:
            self.state.mark_verified(domain, method)
        else:
            self.state.mark_unverified(domain)
        self.state.audit("scope.verify", domain, {"result": method or "failed"})
        return method

    def is_verified(self, domain: str) -> bool:
        row = self.state.scope_row(domain)
        if not row or not row["verified_at"]:
            return False
        age = datetime.now(timezone.utc) - datetime.fromisoformat(row["verified_at"])
        return age < VERIFY_TTL

    def refresh(self) -> None:
        """Re-verify any declared domain whose verification is missing or expired."""
        for d in self.domains:
            if not self.is_verified(d):
                self.verify(d)

    def verified(self) -> list[str]:
        return [d for d in self.domains if self.is_verified(d)]

    def require(self, domain: str) -> None:
        if domain not in self.domains or not self.is_verified(domain):
            self.state.audit("scope.blocked", domain)
            raise ScopeError(f"{domain} is not a verified domain; run `vigil scope verify`")

    def in_scope(self, host: str) -> bool:
        """True when `host` is a verified domain or a subdomain of one.

        Owning a domain implies control of its subdomains, so active checks on
        `api.example.com` are authorised by proof of control of `example.com`.
        """
        h = host.strip().lower().rstrip(".")
        return any(h == d or h.endswith("." + d) for d in self.verified())

    def assert_in_scope(self, host: str) -> None:
        """Hard gate before sending ANY traffic to a host. Raises if out of scope."""
        if not self.in_scope(host):
            self.state.audit("scope.blocked", host, {"reason": "active-scan target out of scope"})
            raise ScopeError(f"{host} is not inside your verified scope; refusing to scan it")

    # --- helpers -----------------------------------------------------------
    def _declared(self, domain: str) -> None:
        if domain not in self.domains:
            raise ScopeError(f"{domain} is not declared in vigil.yaml")

    @staticmethod
    def _check_dns(domain: str, token: str) -> bool:
        try:
            answers = dns.resolver.resolve(f"_vigil.{domain}", "TXT", lifetime=5)
        except Exception:
            return False
        for rr in answers:
            value = b"".join(rr.strings).decode(errors="ignore")
            if value.strip() == f"{TXT_PREFIX}{token}":
                return True
        return False

    @staticmethod
    def _check_wellknown(domain: str, token: str) -> bool:
        try:
            r = httpx.get(
                f"https://{domain}/.well-known/vigil-verify.txt",
                timeout=5, follow_redirects=False,
            )
        except httpx.HTTPError:
            return False
        return r.status_code == 200 and r.text.strip() == token
