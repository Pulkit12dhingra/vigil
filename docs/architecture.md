# Architecture

Vigil v0.1 is a small Python CLI (`src/vigil/`). Everything runs in one process; state is a local
SQLite file.

## Components

| Component | File | Role |
|---|---|---|
| Config | `config.py` | Loads `vigil.yaml` (domains, products, keywords, keys, notify). `${VAR}` values come from the environment. |
| ScopeGuard | `scope.py` | Issues a token per domain, verifies DNS TXT `_vigil.<domain>` or `/.well-known/vigil-verify.txt`, re-verifies after 7 days. `verified()` is the only list of domains sources ever see; `require()` blocks anything else. |
| State | `state.py` | SQLite in `$VIGIL_STATE_DIR` (default `.vigil/`): seen findings (for "new only" reporting), scope tokens and verification, and an append-only **hash-chained audit log** (each row stores the previous row's hash; `vigil audit` re-computes the chain). |
| Source protocol | `sources/base.py` | `name`, `description`, `enabled(ctx)`, `collect(ctx) -> list[Finding]`. `Context` carries the config, the verified domains and a shared HTTP client. |
| Sources | `sources/ct.py`, `kev.py`, `breach.py` | The passive early-warning feeds. |
| Runner | `runner.py` | Refreshes scope, runs each enabled source with error isolation, drops out-of-scope findings, records them, returns the new ones sorted by severity. |
| Report | `report.py` | Renders the run as Markdown. |
| Notify | `notify.py` | Prints the report, writes it to `report_dir`, and sends Telegram only when there is something new. |

## Data flow

```
 vigil.yaml ──► Config ──► ScopeGuard ──(DNS TXT / .well-known)──► verified domains
                               │                                        │
                               └──► State.audit (hash chain)            ▼
                                                              Context(config, domains, http)
                                                                        │
                       ┌──────────────────────┬─────────────────────────┤
                       ▼                      ▼                         ▼
                 ct-lookalike           kev-exposure             breach-exposure
                  (crt.sh)            (CISA KEV + EPSS)              (HIBP)
                       └──────────────────────┴─────────────────────────┘
                                              │ Findings
                                              ▼
                              Runner: scope filter (defence in depth)
                                              │
                                              ▼
                              State.record ──► new findings only
                                              │
                                              ▼
                                Report (Markdown) ──► Notify
                                              stdout · reports/*.md · Telegram
```

## Adding a source

1. Create `src/vigil/sources/<name>.py` with a class that implements the `Source` protocol: a short
   `name`, a one-line `description`, `enabled(ctx)` (return `False` if a required key or setting is
   missing) and `collect(ctx)`.
2. Register it in `all_sources()` in `src/vigil/sources/__init__.py`.
3. **It must be passive**: read public data (APIs, feeds, CT logs) about `ctx.domains` and declared
   products only. No scanning, probing or traffic to the organisation's systems or third parties'.
4. Use only `ctx.domains` (verified), never `ctx.config.domains`. Each `Finding.asset` must be a
   verified domain (or a subdomain of one) or `vendor:product` from the config, otherwise the runner
   drops it.
5. Give each finding a stable `key` so it is reported once, not on every run.
6. Raise on hard failure (the runner isolates it); use `ctx.http` so the User-Agent is consistent.
7. Add tests with mocked HTTP and a line in the README table and `docs/design-provenance.md`.

## Planned multi-agent layout (phases 3-4)

Not implemented. Later phases split the work into agents coordinated by a single orchestrator. Every
agent receives targets only through ScopeGuard, writes to the audit log, and any action that changes
something requires human approval.

| Agent | Phase | Job | LLM? |
|---|---|---|---|
| Coordinator | 3 | Schedules agents, enforces scope and approvals, merges results | Optional (planning); policy checks are deterministic |
| Scope | 1 (exists) | Ownership proof and re-verification | No |
| Threat Intel / Early Warning | 2 (exists) | Passive sources of this release | No (optional LLM summaries) |
| Discovery | 3 | Subdomains and services of verified domains (e.g. subfinder) | No |
| Exposure | 3 | Safe checks on discovered assets (e.g. nuclei with vetted templates) | No |
| Prioritization | 3 | Ranks exposures by exploitability (KEV, EPSS) and business context | Yes |
| Remediation | 3 | Explains fixes in plain language, drafts tickets/config changes | Yes |
| Validation | 3 | Re-tests after a fix to confirm it closed the exposure | Partly (interpreting results) |
| Deception | 4 | Plants and watches honeytokens and canaries on the sensor | No |
| Detection | 4 | Spots attack patterns on the Linux sensor, including autonomous AI attack agents (machine-speed, systematic tool use) | Partly (classification) |
| Response | 4 | Proposes containment inside your own network (block, isolate, rotate); runs only after human approval; never hacks back | Yes (proposal), deterministic execution |
