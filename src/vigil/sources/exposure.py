"""Phase 3 active exposure assessment: probe in-scope hosts with nuclei.

Unlike discovery (passive OSINT), this source sends real traffic to the targets,
so it is strictly gated. scan.py re-checks every target against verified scope
before calling us, and filters our findings so that each finding's `asset` must
be one of the hosts we were handed. We only scan the hosts we are given here.

nuclei is an external Go binary from ProjectDiscovery (MIT). Vigil invokes it as
a subprocess through `tooling` and never imports it; tests monkeypatch
`vigil.tooling.run_jsonl` / `vigil.tooling.have` so the suite never shells out.
"""

from __future__ import annotations

from typing import Any

from .. import tooling
from ..models import Finding, Severity

# nuclei gets a generous budget; a run over several hosts and the full template
# set can take minutes. scan.py uses the same value (EXPOSURE_TIMEOUT).
EXPOSURE_TIMEOUT = 600

# nuclei severity string -> our Severity. Anything else (info, unknown, missing)
# falls back to INFO.
_SEVERITY = {
    "critical": Severity.CRITICAL,
    "high": Severity.HIGH,
    "medium": Severity.MEDIUM,
    "low": Severity.LOW,
    "info": Severity.INFO,
}


def _host_from_value(value: str) -> str:
    """Reduce a host or a URL ('https://api.example.com:443/x') to a bare, lowercase hostname.

    Strips the scheme, any path/query, and the ':port' suffix. Returns "" when
    nothing usable remains, so the caller can skip the result.
    """
    if not isinstance(value, str):
        return ""
    v = value.strip()
    if not v:
        return ""
    # Drop the scheme ("https://host/..." -> "host/...").
    if "://" in v:
        v = v.split("://", 1)[1]
    # Drop any userinfo ("user:pass@host" -> "host"), then path/query/fragment.
    v = v.split("@", 1)[-1]
    for sep in ("/", "?", "#"):
        v = v.split(sep, 1)[0]
    # Drop a ':port' suffix. (Bare IPv6 with ports is not expected from nuclei's
    # host/matched-at fields; a trailing ":443" is the common case.)
    if ":" in v:
        v = v.split(":", 1)[0]
    return v.strip().lower()


def _derive_host(result: dict[str, Any]) -> str:
    """Prefer the result's `host`; fall back to parsing `matched-at`."""
    host = _host_from_value(result.get("host", ""))
    if host:
        return host
    return _host_from_value(result.get("matched-at", ""))


class Exposure:
    """Active exposure assessment of in-scope hosts via nuclei."""

    name = "exposure"
    description = "Active exposure assessment of in-scope hosts via nuclei"

    def available(self) -> bool:
        """True when the nuclei binary is on PATH."""
        return tooling.have("nuclei")

    def scan(self, targets: list[str], http) -> list[Finding]:
        """Run nuclei against `targets` and map its results to Findings.

        `http` is accepted for interface symmetry with the other sources but is
        unused: nuclei does its own networking.
        """
        if not targets:
            return []

        argv = ["nuclei", "-silent", "-jsonl", "-disable-update-check", "-no-interactsh"]
        # `-no-interactsh` disables the out-of-band interaction server, so no
        # external callback host is contacted: the scan stays self-contained,
        # which keeps this active step predictable and avoids leaking targets to
        # a third-party OAST service.
        for host in targets:
            argv += ["-target", host]

        # Let ToolError propagate; scan.py records it as a source error.
        rows = tooling.run_jsonl(argv, timeout=EXPOSURE_TIMEOUT)

        findings: dict[str, Finding] = {}  # key -> Finding, so identical keys dedupe
        for row in rows:
            if not isinstance(row, dict):
                continue

            host = _derive_host(row)
            if not host:
                # No host we can attribute this to; scan.py would drop it anyway.
                continue

            info = row.get("info")
            info = info if isinstance(info, dict) else {}

            name = info.get("name") if isinstance(info.get("name"), str) else ""
            template_id = (
                (row.get("template-id") if isinstance(row.get("template-id"), str) else "")
                or name
                or "finding"
            )
            label = name or template_id

            sev_raw = info.get("severity")
            severity = _SEVERITY.get(sev_raw.lower() if isinstance(sev_raw, str) else "", Severity.INFO)

            matched_at = row.get("matched-at") if isinstance(row.get("matched-at"), str) else ""
            description = info.get("description") if isinstance(info.get("description"), str) else ""

            # url: first reference, else matched-at, else a safe fallback.
            references = info.get("reference")
            url = ""
            if isinstance(references, list):
                for ref in references:
                    if isinstance(ref, str) and ref.strip():
                        url = ref.strip()
                        break
            if not url:
                url = matched_at or f"https://{host}"

            # Plain-English explanation: what was flagged, how bad, where, why, next step.
            where = f" at {matched_at}" if matched_at else ""
            desc = f" {description.strip()}" if description.strip() else ""
            detail = (
                f"nuclei flagged '{label}' ({severity.label}) on {host}{where}.{desc} "
                "Confirm, then remediate on the host or its config; re-run scan to validate the fix."
            )

            key = f"{host}:{template_id}"
            # Dedupe identical keys (same host + template); first one wins.
            findings.setdefault(key, Finding(
                source=self.name,
                key=key,
                severity=severity,
                title=f"{label} on {host}",
                asset=host,
                detail=detail,
                url=url,
            ))

        return list(findings.values())
