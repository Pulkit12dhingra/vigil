"""Command line: `vigil init | scope show | scope verify | watch | audit`."""

from __future__ import annotations

import os
import time
from pathlib import Path

import typer

from . import config as cfgmod
from .notify import deliver
from .report import markdown
from .runner import run
from .scope import ScopeGuard
from .sources import all_sources
from .state import State

app = typer.Typer(help="Vigil: early warning for an attack surface you have proven you own.",
                  no_args_is_help=True)
scope_app = typer.Typer(help="Prove you own the domains before anything runs.")
app.add_typer(scope_app, name="scope")

ConfigOpt = typer.Option("vigil.yaml", "--config", "-c", envvar="VIGIL_CONFIG")

EXAMPLE = """\
organization: my-company
domains:
  - example.com
# Software you run, matched against CISA KEV (actively exploited CVEs)
products:
  - {vendor: microsoft, product: exchange server}
  - {vendor: fortinet, product: fortios}
keywords: []            # brand words for lookalike domains; default = domain names
# Every KEV match is at least HIGH; one with EPSS >= this is raised to CRITICAL.
epss_threshold: 0.1
hibp_api_key: ${HIBP_API_KEY}

# Phase 3: active exposure scanning with nuclei. Off by default; when true,
# `vigil scan` probes your in-scope hosts. `vigil scan --active` turns it on once.
active_scan: false

# Phase 3: LLM-assisted prioritisation. Enabled automatically when a key is set.
prioritize:
  api_key: ${ANTHROPIC_API_KEY}
  model: claude-sonnet-5-5   # or claude-haiku-5-5 (cheaper), claude-opus-5-5 (strongest)
  top_n: 5

notify:
  report_dir: reports
  telegram_bot_token: ${TELEGRAM_BOT_TOKEN}
  telegram_chat_id: ${TELEGRAM_CHAT_ID}
  # Email alerts (sent only when a run finds something new). Fill all three of
  # smtp_host / email_from / email_to to enable. For Gmail: smtp.gmail.com:587
  # with an App Password in SMTP_PASSWORD.
  smtp_host: ""
  smtp_port: 587
  smtp_user: ${SMTP_USER}
  smtp_password: ${SMTP_PASSWORD}
  email_from: ""
  email_to: ""
"""


def _load(path: str):
    c = cfgmod.load(path)
    return c, State(c.state_dir)


@app.command()
def init(path: str = ConfigOpt):
    """Write an example vigil.yaml."""
    p = Path(path)
    if p.exists():
        typer.echo(f"{p} already exists; leaving it alone.")
        raise typer.Exit(1)
    p.write_text(EXAMPLE)
    typer.echo(f"Wrote {p}. Put your domains in it, then run `vigil scope show`.")


@scope_app.command("show")
def scope_show(path: str = ConfigOpt):
    """Print the proof each domain needs, and its status."""
    c, s = _load(path)
    g = ScopeGuard(c.domains, s)
    for d in c.domains:
        status = "✅ verified" if g.is_verified(d) else "❌ not verified"
        typer.echo(f"{status}  {g.instructions(d)}\n")


@scope_app.command("verify")
def scope_verify(path: str = ConfigOpt):
    """Check the proof for every declared domain now."""
    c, s = _load(path)
    g = ScopeGuard(c.domains, s)
    ok = True
    for d in c.domains:
        m = g.verify(d)
        typer.echo(f"{'✅' if m else '❌'} {d}" + (f"  ({m})" if m else ""))
        ok &= bool(m)
    raise typer.Exit(0 if ok else 1)


@app.command()
def sources(path: str = ConfigOpt):
    """List the early-warning sources."""
    for src in all_sources():
        typer.echo(f"{src.name:16} {src.description}")


@app.command()
def watch(
    path: str = ConfigOpt,
    every: int = typer.Option(0, help="Repeat every N hours (0 = run once). Used in Docker."),
):
    """Run every source on the verified domains and report what is new."""
    while True:
        c, s = _load(path)
        r = run(c, s)
        deliver(markdown(c.organization, r), c.notify, has_news=bool(r.new))
        s.db.close()
        if every <= 0:
            raise typer.Exit(0 if r.domains else 2)
        time.sleep(every * 3600)


@app.command()
def scan(
    path: str = ConfigOpt,
    active: bool = typer.Option(
        False, "--active",
        help="Turn on active exposure scanning (nuclei) for this run, even if "
             "active_scan is off in the config. Only in-scope hosts are probed."),
):
    """Phase 3: discover subdomains in scope, assess exposure, and prioritise."""
    from .report import scan_markdown
    from .scan import scan as run_scan

    c, s = _load(path)
    if active:
        c.active_scan = True
    r = run_scan(c, s)
    deliver(scan_markdown(c.organization, r), c.notify, has_news=bool(r.new))
    s.db.close()
    raise typer.Exit(0 if r.domains else 2)


@app.command()
def audit(path: str = ConfigOpt):
    """Check that the audit log has not been edited."""
    if Path(path).exists():
        _, s = _load(path)
    else:
        # The audit log lives in the state dir, which we can find without a config.
        s = State(Path(os.environ.get("VIGIL_STATE_DIR", ".vigil")))
    ok = s.verify_audit()
    typer.echo("✅ audit log intact" if ok else "❌ audit log has been tampered with")
    raise typer.Exit(0 if ok else 1)


if __name__ == "__main__":
    app()
