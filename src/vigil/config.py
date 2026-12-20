"""Load vigil.yaml: what the organisation declares it owns and runs."""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path

import yaml


@dataclass
class Product:
    vendor: str
    product: str


@dataclass
class NotifyConfig:
    telegram_bot_token: str = ""
    telegram_chat_id: str = ""
    report_dir: str = ""


@dataclass
class Config:
    organization: str
    domains: list[str]
    products: list[Product] = field(default_factory=list)
    keywords: list[str] = field(default_factory=list)   # brand words for lookalike detection
    epss_threshold: float = 0.1
    hibp_api_key: str = ""
    notify: NotifyConfig = field(default_factory=NotifyConfig)
    state_dir: Path = Path(".vigil")


def _env(value: str) -> str:
    """Allow `${VAR}` in yaml so secrets stay out of the file."""
    if isinstance(value, str) and value.startswith("${") and value.endswith("}"):
        return os.environ.get(value[2:-1], "")
    return value or ""


def load(path: str | Path) -> Config:
    raw = yaml.safe_load(Path(path).read_text()) or {}
    domains = [d.strip().lower().rstrip(".") for d in raw.get("domains", []) if d]
    if not domains:
        raise ValueError("vigil.yaml must list at least one domain under `domains`")
    notify = raw.get("notify", {}) or {}
    return Config(
        organization=raw.get("organization", "my-org"),
        domains=domains,
        products=[Product(p["vendor"].lower(), p["product"].lower()) for p in raw.get("products", [])],
        keywords=[k.lower() for k in raw.get("keywords", [])]
        or [d.split(".")[0] for d in domains],
        epss_threshold=float(raw.get("epss_threshold", 0.1)),
        hibp_api_key=_env(raw.get("hibp_api_key", "")),
        notify=NotifyConfig(
            telegram_bot_token=_env(notify.get("telegram_bot_token", "")),
            telegram_chat_id=_env(notify.get("telegram_chat_id", "")),
            report_dir=notify.get("report_dir", ""),
        ),
        state_dir=Path(os.environ.get("VIGIL_STATE_DIR", raw.get("state_dir", ".vigil"))),
    )
