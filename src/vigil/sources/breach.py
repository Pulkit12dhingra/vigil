"""Breach exposure: accounts on your verified domains found in public data breaches.

Uses the Have I Been Pwned domain search API (v3). HIBP only answers for domains
verified in the HIBP dashboard, which matches Vigil's own ownership model: you
can only look up domains you have proven you control.

Data returned is the email alias (the part before @) and the breach names. There
are never passwords in the response.
"""

from __future__ import annotations

import time
from datetime import datetime, timedelta, timezone

import httpx

from ..models import Finding, Severity
from .base import Context

API = "https://haveibeenpwned.com/api/v3"
RECENT = timedelta(days=90)
MAX_EXAMPLES = 5
MAX_RETRY_WAIT = 60  # seconds; never sleep longer than this on a 429


class BreachExposure:
    name = "breach-exposure"
    description = "Accounts on your domains that appear in public data breaches (HIBP)"

    def enabled(self, ctx: Context) -> bool:
        return bool(ctx.config.hibp_api_key)

    def collect(self, ctx: Context) -> list[Finding]:
        headers = {"hibp-api-key": ctx.config.hibp_api_key}
        per_domain: dict[str, dict[str, list[str]]] = {}
        for domain in ctx.domains:
            per_domain[domain] = self._domain_search(ctx.http, domain, headers)

        if not any(per_domain.values()):
            return []
        catalog = self._breach_catalog(ctx.http)

        findings: list[Finding] = []
        now = datetime.now(timezone.utc)
        for domain, aliases in per_domain.items():
            # invert alias -> [breach]  into  breach -> [alias]
            by_breach: dict[str, list[str]] = {}
            for alias, breaches in aliases.items():
                for b in breaches or []:
                    by_breach.setdefault(b, []).append(alias)
            for breach, who in sorted(by_breach.items()):
                findings.append(self._finding(domain, breach, sorted(set(who)),
                                              catalog.get(breach, {}), now))
        return findings

    # --- HTTP ------------------------------------------------------------------
    def _get(self, http: httpx.Client, url: str, headers: dict | None = None) -> httpx.Response:
        r = http.get(url, headers=headers or {})
        if r.status_code == 429:
            time.sleep(_retry_after(r))
            r = http.get(url, headers=headers or {})
        return r

    def _domain_search(self, http: httpx.Client, domain: str, headers: dict) -> dict[str, list[str]]:
        r = self._get(http, f"{API}/breacheddomain/{domain}", headers)
        if r.status_code == 404:
            return {}
        if r.status_code in (401, 403):
            raise RuntimeError(
                f"HIBP refused the domain search for {domain} (HTTP {r.status_code}). "
                "Check hibp_api_key, and make sure the domain is verified in the "
                "HIBP dashboard (https://haveibeenpwned.com/DomainSearch)."
            )
        if r.status_code == 429:
            raise RuntimeError(f"HIBP rate limit hit for {domain} even after waiting; try later.")
        r.raise_for_status()
        data = r.json() or {}
        if not isinstance(data, dict):
            raise RuntimeError(f"unexpected HIBP response for {domain}: {type(data).__name__}")
        return data

    def _breach_catalog(self, http: httpx.Client) -> dict[str, dict]:
        r = self._get(http, f"{API}/breaches")
        r.raise_for_status()
        return {b["Name"]: b for b in r.json() if isinstance(b, dict) and "Name" in b}

    # --- shaping -----------------------------------------------------------------
    def _finding(self, domain: str, breach: str, aliases: list[str], meta: dict,
                 now: datetime) -> Finding:
        classes = meta.get("DataClasses") or []
        has_pw = "Passwords" in classes
        added = _parse_dt(meta.get("AddedDate", ""))
        recent = added is not None and now - added <= RECENT
        if has_pw and recent:
            sev = Severity.CRITICAL
        elif has_pw:
            sev = Severity.HIGH
        else:
            sev = Severity.MEDIUM

        title_name = meta.get("Title") or breach
        n = len(aliases)
        examples = ", ".join(f"{a}@" for a in aliases[:MAX_EXAMPLES])
        if n > MAX_EXAMPLES:
            examples += f" and {n - MAX_EXAMPLES} more"

        when = []
        if meta.get("BreachDate"):
            when.append(f"breached {meta['BreachDate']}")
        if added:
            when.append(f"added to HIBP {added.date().isoformat()}")
        when_txt = f" ({', '.join(when)})" if when else ""
        parts = [f"{n} account(s) on {domain} appear in the {title_name} breach{when_txt}: {examples}."]
        if classes:
            parts.append(f"Exposed data: {', '.join(classes)}.")
        if meta and not meta.get("IsVerified", True):
            parts.append("HIBP marks this breach as unverified.")
        if has_pw:
            parts.append(
                "Force a password reset for these accounts, enforce MFA, and check "
                "whether the same password was reused on other services."
            )
        else:
            parts.append(
                "No passwords were in this breach, but expect targeted phishing at these "
                "addresses: warn the users, enforce MFA, and check for password reuse."
            )

        return Finding(
            source=self.name,
            key=f"{domain}:{breach}",
            severity=sev,
            title=f"{n} account(s) on {domain} found in the {title_name} breach",
            asset=domain,
            detail=" ".join(parts),
            url=f"https://haveibeenpwned.com/PwnedWebsites#{breach}",
        )


def _retry_after(r: httpx.Response) -> float:
    try:
        wait = float(r.headers.get("retry-after", "2"))
    except ValueError:
        wait = 2.0
    return max(0.0, min(wait, MAX_RETRY_WAIT))


def _parse_dt(value: str) -> datetime | None:
    if not value:
        return None
    try:
        dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
