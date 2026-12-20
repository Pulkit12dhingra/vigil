"""Deliver the report: always to stdout, optionally to a file and Telegram."""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path

import httpx

from .config import NotifyConfig


def deliver(text: str, cfg: NotifyConfig, has_news: bool) -> list[str]:
    done = ["stdout"]
    print(text)
    if cfg.report_dir:
        d = Path(cfg.report_dir)
        d.mkdir(parents=True, exist_ok=True)
        name = datetime.now(timezone.utc).strftime("vigil-%Y%m%d-%H%M%S.md")
        (d / name).write_text(text)
        done.append(str(d / name))
    # Only ping the phone when there is something new to look at.
    if has_news and cfg.telegram_bot_token and cfg.telegram_chat_id:
        r = httpx.post(
            f"https://api.telegram.org/bot{cfg.telegram_bot_token}/sendMessage",
            json={"chat_id": cfg.telegram_chat_id, "text": text[:4000]},
            timeout=15,
        )
        r.raise_for_status()
        done.append("telegram")
    return done
