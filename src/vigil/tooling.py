"""Run external security tools (subfinder, nuclei) as subprocesses.

These are optional Go binaries from ProjectDiscovery (MIT). Vigil invokes them
as separate processes and never imports them, so their licences stay separate
from ours. If a binary is not installed, the source that needs it is simply
disabled with a clear message — Vigil never fails because a tool is missing.

Tests monkeypatch `run_jsonl` (and `have`) so the suite never shells out.
"""

from __future__ import annotations

import json
import shutil
import subprocess


class ToolError(RuntimeError):
    """A tool is missing, timed out, or exited non-zero."""


def have(binary: str) -> bool:
    """True when `binary` is on PATH."""
    return shutil.which(binary) is not None


def run_jsonl(argv: list[str], timeout: int, input_text: str | None = None) -> list[dict]:
    """Run a tool that prints one JSON object per line (subfinder -json, nuclei -jsonl).

    Returns the parsed lines. Raises ToolError if the binary is missing, the run
    times out, or it exits non-zero. Non-JSON lines (banners, progress) are skipped.
    """
    if not have(argv[0]):
        raise ToolError(f"{argv[0]} is not installed")
    try:
        proc = subprocess.run(
            argv,
            input=input_text,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        raise ToolError(f"{argv[0]} timed out after {timeout}s") from exc
    except OSError as exc:
        raise ToolError(f"could not run {argv[0]}: {exc}") from exc

    if proc.returncode != 0:
        err = (proc.stderr or "").strip().splitlines()
        tail = err[-1] if err else f"exit {proc.returncode}"
        raise ToolError(f"{argv[0]} failed: {tail}")

    out: list[dict] = []
    for line in proc.stdout.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
        except ValueError:
            continue
        if isinstance(obj, dict):
            out.append(obj)
    return out
