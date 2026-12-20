# Design provenance (clean-room record)

This file records where Vigil's ideas come from, so that anyone can check the project was written
independently. Update it whenever a feature is designed, especially one that resembles something a
commercial product offers.

## Public sources consulted

| Source | Used for |
|---|---|
| Gartner's public description of Continuous Threat Exposure Management (CTEM): scoping, discovery, prioritisation, validation, mobilisation | Overall phase structure (concept only, from public articles) |
| MITRE ATT&CK (attack.mitre.org), in particular Reconnaissance and Resource Development tactics | Which pre-attack signals are worth watching (e.g. acquiring lookalike domains) |
| CISA Known Exploited Vulnerabilities catalog and its JSON feed documentation | `kev-exposure` data and matching |
| FIRST EPSS model documentation and public API | Ranking KEV matches by exploitation likelihood |
| Certificate Transparency (RFC 6962 / RFC 9162) and crt.sh public interface | `ct-lookalike` |
| Have I Been Pwned API v3 public documentation | `breach-exposure` |
| ACME / Let's Encrypt-style DNS TXT and `.well-known` validation patterns (RFC 8555, RFC 8615) | Ownership verification design |
| Open source project documentation (subfinder, nuclei) | Phase 3 planning only; invoked as external tools, not copied |

## Not used

- Code, prompts, detection rules, scoring formulas, UI, screenshots or documentation from commercial
  exposure-management, BAS or pentest-automation products (e.g. Pentera, Cymulate, XM Cyber).
- Trial accounts, demos, customer portals, leaked or NDA material of any vendor.
- Decompiled, disassembled or otherwise reverse-engineered software.
- Code from GPL/AGPL projects (they may only be run as external processes).

## Rule for competitor-inspired features

When a feature is inspired by something a competitor offers:

1. A **spec writer** describes the desired behaviour using only public sources, and lists those
   sources in the log below.
2. A different person (or a separate agent session with no access to the competitor material), the
   **implementer**, builds it from that spec alone.
3. The spec is committed (e.g. under `docs/specs/`) before implementation starts.

The spec writer and the implementer must not be the same person for that feature.

## Log

| Date | Feature | Public source(s) | Spec author | Implementer |
|---|---|---|---|---|
| 2026-12 | Scope verification (DNS TXT / .well-known) | RFC 8555, RFC 8615 | Vigil contributors | Vigil contributors |
| 2026-12 | `ct-lookalike` | RFC 6962, crt.sh | Vigil contributors | Vigil contributors |
| 2026-12 | `kev-exposure` | CISA KEV, FIRST EPSS docs | Vigil contributors | Vigil contributors |
| 2026-12 | `breach-exposure` | HIBP API v3 docs | Vigil contributors | Vigil contributors |
| | | | | |
