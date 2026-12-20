"""LLM-assisted prioritisation: turn many findings into the few that matter.

This is the "purple team" layer. Given the raw findings, it asks a Claude model
to pick the handful that matter most for this organisation and say why, in plain
language. It is optional: without an API key, or on any error, it returns None and
the caller falls back to a plain severity sort — Vigil never depends on an LLM to
produce a report.

Only the findings are sent to the API: titles, severities and details that Vigil
already holds. No credentials, no raw traffic, nothing about the user's identity.
"""

from __future__ import annotations

import json
from dataclasses import dataclass

import httpx

from .config import PrioritizeConfig
from .models import Finding

API_URL = "https://api.anthropic.com/v1/messages"
ANTHROPIC_VERSION = "2023-06-01"

SYSTEM = (
    "You are a purple-team analyst triaging early-warning security signals for one "
    "organisation. You are given a JSON list of findings, each with an index, a source, "
    "a severity, the asset it concerns, and a detail string. Choose the few that most "
    "deserve attention right now, judging by real exploitability, exposure and likely "
    "business impact, not severity alone. Be concrete and brief. Reply with ONLY a JSON "
    "object, no prose around it, of the form: "
    '{"summary": "<2-3 sentences on the overall picture>", '
    '"ranked": [{"index": <int>, "rationale": "<one sentence: why this one, what to do first>"}]}. '
    "Order `ranked` most urgent first. Use only the indices you were given."
)


@dataclass
class Priority:
    finding: Finding
    rationale: str


@dataclass
class PriorityResult:
    summary: str
    ranked: list[Priority]


def prioritize(
    findings: list[Finding], cfg: PrioritizeConfig, http: httpx.Client
) -> PriorityResult | None:
    if not cfg.enabled or not cfg.api_key or not findings:
        return None
    try:
        payload = _build_payload(findings, cfg)
        resp = http.post(
            API_URL,
            headers={
                "x-api-key": cfg.api_key,
                "anthropic-version": ANTHROPIC_VERSION,
                "content-type": "application/json",
            },
            json=payload,
            timeout=60,
        )
        resp.raise_for_status()
        text = _text_from_response(resp.json())
        data = json.loads(_strip_fences(text))
        return _to_result(data, findings, cfg.top_n)
    except (httpx.HTTPError, ValueError, KeyError, TypeError, IndexError):
        # Any failure degrades to the plain severity sort; never break a run.
        return None


def _build_payload(findings: list[Finding], cfg: PrioritizeConfig) -> dict:
    compact = [
        {
            "index": i,
            "source": f.source,
            "severity": f.severity.label,
            "asset": f.asset,
            "detail": f.detail[:600],
        }
        for i, f in enumerate(findings)
    ]
    user = (
        f"Pick the top {cfg.top_n} findings that matter most. "
        f"Findings:\n{json.dumps(compact, ensure_ascii=False)}"
    )
    return {
        "model": cfg.model,
        "max_tokens": 1024,
        "system": SYSTEM,
        "messages": [{"role": "user", "content": user}],
    }


def _text_from_response(body: dict) -> str:
    """Concatenate the text blocks of a Messages API response."""
    return "".join(
        block.get("text", "")
        for block in body.get("content", [])
        if block.get("type") == "text"
    )


def _strip_fences(text: str) -> str:
    t = text.strip()
    if t.startswith("```"):
        t = t.split("\n", 1)[1] if "\n" in t else t
        t = t.rsplit("```", 1)[0]
    return t.strip()


def _to_result(data: dict, findings: list[Finding], top_n: int) -> PriorityResult:
    ranked: list[Priority] = []
    for item in data.get("ranked", [])[:top_n]:
        idx = int(item["index"])
        if 0 <= idx < len(findings):
            ranked.append(Priority(findings[idx], str(item.get("rationale", "")).strip()))
    return PriorityResult(summary=str(data.get("summary", "")).strip(), ranked=ranked)
