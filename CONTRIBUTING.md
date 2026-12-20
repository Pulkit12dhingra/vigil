# Contributing to Vigil

Thanks for helping. Small, focused pull requests are easiest to review.

## Ground rules

- **Defensive and scoped.** Every feature must respect scope verification: it acts only on verified
  domains (or declared products), and passive sources never send traffic to the organisation's
  systems. No hack-back features. See [ACCEPTABLE_USE.md](ACCEPTABLE_USE.md).
- **Tests.** Add tests under `tests/`; mock network calls (we use `respx`). `pip install -e '.[dev]'`
  then `pytest`.
- **New sources** follow the steps in [docs/architecture.md](docs/architecture.md#adding-a-source).

## Clean-room rule

Vigil must be independently written. Never contribute:

- code, prompts, detection rules, attack playbooks, scoring formulas, UI designs or documentation text
  copied or paraphrased from commercial products (for example Pentera, Cymulate, XM Cyber, or any
  other vendor), including from trials, demos, leaked material or customer portals;
- anything derived from decompiled, disassembled or reverse-engineered software;
- material you obtained under an NDA or a license that forbids reuse.

Public specifications, standards, papers and vendors' *public marketing descriptions of concepts*
may inform what a feature does; the implementation must be your own. If a feature is inspired by a
competitor, record it in [docs/design-provenance.md](docs/design-provenance.md) and follow the
spec-writer / implementer separation described there.

## Licensing of contributions

- Contributions are accepted under the project's licence, the GNU AGPL-3.0-or-later.
- Sign off every commit with the [Developer Certificate of Origin](https://developercertificate.org/):
  `git commit -s` adds `Signed-off-by: Your Name <you@example.com>`, certifying you have the right to
  submit the work. By signing off you also agree that the maintainer may offer the project (including
  your contribution) under a separate commercial licence — this is what keeps the open-core model
  viable; your contribution always remains available under the AGPL as well.
- Dependencies must have AGPL-3.0-compatible licenses (MIT, BSD, ISC, Apache-2.0, PSF...). Apache-2.0
  is one-way compatible *into* AGPL-3.0, which is why the core can move to AGPL while still using it.
- **GPL/AGPL tools** (for example OpenVAS/GVM, reNgine) may only be invoked as separate external
  processes or services. Never import, link, vendor or copy their code into Vigil.
