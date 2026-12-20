"""Certificate Transparency lookalike detection.

Attackers who prepare a phishing campaign usually get a TLS certificate for
their fake site first, and every publicly trusted certificate is logged in
Certificate Transparency. We search the public crt.sh index for names that
contain the organisation's brand keywords (or look like typos of its domains)
and were issued recently. We only read crt.sh; we never contact the
lookalike sites themselves.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from urllib.parse import quote

import httpx

from ..models import Finding, Severity
from .base import Context

CRT_SH = "https://crt.sh/"
LOOKBACK = timedelta(days=30)
MAX_NAMES = 500           # cap per run: crt.sh can return thousands of rows
QUERY_TIMEOUT = 60.0      # crt.sh is slow; give it time, but never hang forever

PHISHY_WORDS = ("login", "secure", "account", "verify", "pay", "support", "mail", "sso", "portal")

# Character swaps attackers use to make a name read like the real one.
# Multi-char sequences first so "rn" is folded before single chars.
HOMOGLYPHS = (("rn", "m"), ("vv", "w"), ("cl", "d"), ("0", "o"), ("1", "l"),
              ("3", "e"), ("5", "s"), ("i", "l"))

# Second-level suffixes where the registrable domain has three labels (acme.co.uk).
TWO_PART_SUFFIXES = {"co.uk", "org.uk", "ac.uk", "gov.uk", "com.au", "net.au", "org.au",
                     "co.jp", "co.nz", "com.br", "com.mx", "co.za", "co.in", "com.tr"}


@dataclass
class _Hit:
    name: str
    issued: datetime
    cert_id: int | None


class CTLookalike:
    name = "ct-lookalike"
    description = "New TLS certificates for domains imitating your brand (crt.sh)"

    def enabled(self, ctx: Context) -> bool:
        return bool(ctx.config.keywords)

    def collect(self, ctx: Context) -> list[Finding]:
        # Anything the org declares is "ours", verified or not: never flag it.
        owned = sorted({d.lower().rstrip(".") for d in [*ctx.config.domains, *ctx.domains]})
        keywords = [k.lower() for k in ctx.config.keywords if k.strip()]
        since = datetime.now(timezone.utc) - LOOKBACK

        hits: dict[str, _Hit] = {}
        failures = 0
        for kw in keywords:
            try:
                rows = self._query(ctx.http, kw)
            except (httpx.HTTPError, ValueError):
                failures += 1          # crt.sh is flaky: one bad keyword must not sink the run
                continue
            for row in rows:
                if len(hits) >= MAX_NAMES:
                    break
                issued = _issued_at(row)
                if issued is None or issued < since:
                    continue
                for name in sorted(_names(row)):
                    if len(hits) >= MAX_NAMES:
                        break
                    if _is_owned(name, owned) or name in hits:
                        continue
                    hits[name] = _Hit(name, issued, row.get("id"))
        if keywords and failures == len(keywords):
            raise RuntimeError("crt.sh did not answer for any keyword (timeout or error)")

        findings: list[Finding] = []
        for hit in hits.values():
            f = self._classify(hit, keywords, owned, ctx.domains)
            if f is not None:
                findings.append(f)
        return findings

    # -- crt.sh ---------------------------------------------------------------

    def _query(self, http: httpx.Client, keyword: str) -> list[dict]:
        # `%kw%` is crt.sh's wildcard; httpx encodes it to %25kw%25.
        resp = http.get(
            CRT_SH,
            params={"q": f"%{keyword}%", "output": "json", "exclude": "expired"},
            timeout=QUERY_TIMEOUT,
        )
        resp.raise_for_status()
        if not resp.content.strip():
            return []
        data = resp.json()
        return data if isinstance(data, list) else []

    # -- classification -------------------------------------------------------

    def _classify(self, hit: _Hit, keywords: list[str], owned: list[str],
                  verified: list[str]) -> Finding | None:
        name = hit.name
        keyword = next((k for k in keywords if k in name), None)
        squatted = _typosquat_target(name, owned)
        if keyword is None and squatted is None:
            return None  # a SAN on the same cert that has nothing to do with us

        target = _pick_asset(squatted, keyword, verified)
        if target is None:
            return None  # no verified domain to attach it to; runner would drop it anyway

        phishy = [w for w in PHISHY_WORDS if w in name]
        issued = hit.issued.date().isoformat()
        if squatted is not None:
            severity = Severity.HIGH
            why = (f"'{_registered(name)}' looks like a typo or character swap of your domain "
                   f"'{squatted}'.")
        elif phishy:
            severity = Severity.HIGH
            why = (f"It contains your brand '{keyword}' together with "
                   f"{', '.join(repr(w) for w in phishy)}, words typical of fake login pages.")
        else:
            severity = Severity.MEDIUM
            why = f"It contains your brand '{keyword}' but is not one of your domains."

        detail = (
            f"A TLS certificate for {name} was issued on {issued}. {why} "
            "Attackers often get a certificate a few days before launching a phishing site, "
            "so this may be preparation for a campaign against your users or staff. "
            "What to do: check whether the name belongs to you or a partner; if not, monitor it, "
            "report it to the registrar's abuse contact and to the certificate authority, warn "
            "your helpdesk, and consider a takedown request or a UDRP complaint."
        )
        return Finding(
            source=self.name,
            key=name,
            severity=severity,
            title=f"Lookalike certificate: {name}",
            asset=target,
            detail=detail,
            url=f"{CRT_SH}?q={quote(name)}",
        )


# -- helpers ------------------------------------------------------------------

def _issued_at(row: dict) -> datetime | None:
    """Use not_before (when the cert became valid), falling back to the log time."""
    for field in ("not_before", "entry_timestamp"):
        raw = row.get(field)
        if not raw:
            continue
        try:
            dt = datetime.fromisoformat(str(raw).replace("Z", "+00:00"))
        except ValueError:
            continue
        return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    return None


def _names(row: dict) -> set[str]:
    """All DNS names on a crt.sh row, normalised; drops wildcards' `*.` and emails."""
    raw = f"{row.get('name_value', '')}\n{row.get('common_name', '')}"
    out: set[str] = set()
    for n in raw.split("\n"):
        n = n.strip().lower().rstrip(".")
        while n.startswith("*."):
            n = n[2:]
        if n and "@" not in n and " " not in n and "." in n:
            out.add(n)
    return out


def _is_owned(name: str, owned: list[str]) -> bool:
    return any(name == d or name.endswith("." + d) for d in owned)


def _registered(name: str) -> str:
    """Registrable domain, e.g. login.acme-secure.co.uk -> acme-secure.co.uk (no PSL; good enough)."""
    labels = name.split(".")
    n = 3 if ".".join(labels[-2:]) in TWO_PART_SUFFIXES and len(labels) >= 3 else 2
    return ".".join(labels[-n:])


def _label(domain: str) -> str:
    return _registered(domain).split(".")[0]


def _fold(s: str) -> str:
    for a, b in HOMOGLYPHS:
        s = s.replace(a, b)
    return s


def _distance(a: str, b: str) -> int:
    """Levenshtein distance (small strings, plain DP)."""
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


def _typosquat_target(name: str, owned: list[str]) -> str | None:
    """Owned domain whose label `name`'s registered label imitates, else None."""
    reg = _registered(name)
    label = reg.split(".")[0]
    for d in owned:
        own_label = _label(d)
        if reg == _registered(d):
            continue  # same registrable domain is ours (already excluded upstream)
        if label == own_label:
            return d  # same brand, different TLD: acme.net vs acme.com
        if _fold(label) == _fold(own_label):
            return d  # homoglyph swap: acrne -> acme, g00gle -> google
        # Short labels give too many false positives at distance 2.
        limit = 2 if len(own_label) >= 6 else 1 if len(own_label) >= 4 else 0
        if limit and _distance(label, own_label) <= limit:
            return d
    return None


def _pick_asset(squatted: str | None, keyword: str | None, verified: list[str]) -> str | None:
    """The verified domain this lookalike imitates (Finding.asset must be in scope)."""
    if not verified:
        return None
    if squatted and any(squatted == d or squatted.endswith("." + d) for d in verified):
        return squatted
    if keyword:
        for d in verified:
            if keyword in _label(d):
                return d
    return verified[0]
