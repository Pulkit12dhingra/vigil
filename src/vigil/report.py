"""Turn a run into a short report a non-specialist can act on."""

from __future__ import annotations

from datetime import datetime, timezone

from .models import Severity
from .runner import RunResult

ICON = {
    Severity.CRITICAL: "🔴", Severity.HIGH: "🟠", Severity.MEDIUM: "🟡",
    Severity.LOW: "🔵", Severity.INFO: "⚪",
}


def markdown(org: str, r: RunResult) -> str:
    day = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    lines = [f"# Vigil · {org} · {day}", ""]
    if not r.domains:
        lines += ["No verified domains, so nothing was checked.",
                  "Run `vigil scope show` and add the DNS record it prints."]
        return "\n".join(lines)

    lines.append(f"Checked: {', '.join(r.domains)}")
    if not r.new:
        lines += ["", "Nothing new since the last run. ✅"]
    else:
        lines += ["", f"**{len(r.new)} new signal(s)**", ""]
        for f in r.new:
            lines.append(f"{ICON[f.severity]} **{f.title}**  ({f.severity.label}, {f.source})")
            if f.detail:
                lines.append(f"   {f.detail}")
            if f.url:
                lines.append(f"   {f.url}")
            lines.append("")
    if r.skipped:
        lines.append(f"_Not configured: {', '.join(r.skipped)}_")
    for name, err in r.errors.items():
        lines.append(f"_⚠️ {name} failed: {err}_")
    return "\n".join(lines).rstrip() + "\n"
