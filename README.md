# Vigil

**Open source early warning for your own attack surface: know you're being targeted before the attack.**

Vigil watches public data about the domains and software *you have proven you own*, and tells you when
something changes that usually comes before an attack: a lookalike domain gets a TLS certificate, a
product you run lands in CISA's list of actively exploited vulnerabilities, or accounts on your domain
show up in a new data breach. It runs on a laptop, a small server or in Docker, keeps its state in a
local SQLite file, and sends a Markdown report (and optionally a Telegram message) when there is
something new.

> **Status: v0.1, passive only.** Vigil reads public data sources. It does not scan, probe or send
> traffic to your systems or anyone else's. It is early software: expect rough edges and false
> positives, and treat its output as a prompt to look, not as a verdict.

## Why

Most attacks leave traces before they land. Phishing campaigns register lookalike domains and get
certificates for them days ahead. Mass exploitation follows a vulnerability being added to CISA KEV.
Credential stuffing follows a breach. Large companies pay for threat-intel feeds that watch for this;
small teams usually find out afterwards. Vigil is a small, auditable tool that watches the same free
or cheap public signals for you, restricted to assets you can prove are yours.

## What it checks

| Source | Signal | Data source | Needs a key? |
|---|---|---|---|
| `ct-lookalike` | New TLS certificates for domains that look like yours (typosquats, brand + keyword) | [crt.sh](https://crt.sh) Certificate Transparency search | No |
| `kev-exposure` | Products you declared that have actively exploited CVEs, ranked by exploitation likelihood | [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) + [FIRST EPSS](https://www.first.org/epss/) | No |
| `breach-exposure` | Accounts on your domains that appear in public data breaches | [Have I Been Pwned](https://haveibeenpwned.com) domain search | Yes: HIBP API key, and the domain verified in your HIBP dashboard |

A source whose settings are missing (no products declared, no HIBP key) is skipped, not failed.
Each finding is reported once; later runs only report what is new. Run `vigil sources` to list them.

## Quickstart

### Local (Python 3.11+)

```bash
# with uv
uv venv && source .venv/bin/activate
uv pip install .
# or with pip
python -m venv .venv && source .venv/bin/activate
pip install .

vigil init                 # writes vigil.yaml
$EDITOR vigil.yaml         # your domains, the products you run
vigil scope show           # prints the DNS TXT record (or file) each domain needs
# ...publish the record at your DNS provider...
vigil scope verify         # checks the proof
vigil watch                # runs every source once and prints the report
```

Secrets are referenced in `vigil.yaml` as `${HIBP_API_KEY}` etc. and read from the environment.
See [`vigil.example.yaml`](vigil.example.yaml) for a commented config.

### Docker

```bash
docker build -t vigil .
mkdir data
docker run --rm -v "$PWD/data:/data" vigil init           # writes data/vigil.yaml
$EDITOR data/vigil.yaml
docker run --rm -v "$PWD/data:/data" vigil scope show
# ...publish the DNS TXT record...
docker run --rm -v "$PWD/data:/data" vigil scope verify
docker run --rm -v "$PWD/data:/data" --env-file .env vigil watch   # one run
```

To keep it running and check once a day, use Compose (`cp .env.example .env` first if you want
HIBP or Telegram):

```bash
docker compose up -d       # runs `vigil watch --every 24`
docker compose logs -f
```

Everything Vigil keeps lives in `./data`: `vigil.yaml`, the `.vigil/` state directory (SQLite: seen
findings, verified scope, audit log) and `reports/`. The container runs as the unprivileged user
`vigil` (uid 10001); on a Linux host, make `./data` writable for it (`sudo chown 10001 data`) or add
`--user "$(id -u):$(id -g)"`.

## Ownership verification (mandatory)

Vigil will not look at a domain until you prove you control it. `vigil scope show` gives each domain
a random token; publish **either**:

- a DNS TXT record: `_vigil.<domain>` with value `vigil-verify=<token>`, or
- a file at `https://<domain>/.well-known/vigil-verify.txt` containing `<token>`.

`vigil scope verify` checks the proof. Verification is trusted for 7 days and then re-checked
automatically, so a domain that changes hands drops out of scope on its own. Only verified domains are
passed to the sources, and the runner drops any finding about an asset outside that scope as a second
line of defence. Every verification, blocked action and source run is written to a hash-chained audit
log; `vigil audit` checks it has not been edited.

Why it's mandatory: the same signals that warn a defender can help an attacker pick a target. Tying
every check to proof of control keeps Vigil a tool for watching your own house, and it is the
foundation later phases (which will do active checks) depend on. Products are declared, not verified,
because KEV matching only compares your list against a public catalogue and touches no system.

## Roadmap

1. **Scope verification** - prove ownership before anything runs (done).
2. **Passive early warning** - certificate transparency, KEV/EPSS, breach data, reports and alerts
   (**this release**).
3. **Discovery and exposure assessment** - asset discovery and safe checks with tools like subfinder
   and nuclei, strictly limited to verified scope; LLM-assisted prioritisation, remediation guidance
   and validation that a fix worked.
4. **Linux sensor** - a mini PC or Raspberry Pi on your network with deception (honeytokens,
   canaries), detection of autonomous AI attack agents (research agents such as Stanford's ARTEMIS,
   offensive frameworks such as HexStrike-AI or Villager) and automated response that a human approves.

Phases 3 and 4 are plans, not code. Vigil will never "hack back": responses stay inside your own
environment. See [docs/architecture.md](docs/architecture.md) for the planned agent layout.

## Responsible use, security, provenance

- [ACCEPTABLE_USE.md](ACCEPTABLE_USE.md) - defensive use on assets you own or are authorised to assess.
- [SECURITY.md](SECURITY.md) - how to report a vulnerability in Vigil.
- [CONTRIBUTING.md](CONTRIBUTING.md) - including the clean-room rule.
- [docs/design-provenance.md](docs/design-provenance.md) - what public sources the design draws on.
- [docs/architecture.md](docs/architecture.md) - components, data flow, how to add a source.

## License

Apache License 2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
