## What this changes

<!-- A short description of the change and why. Link the issue it closes, e.g. "Closes #12". -->

## Checklist

- [ ] Tests pass locally (`pytest`), and new behaviour has tests with network calls mocked (`respx`)
- [ ] Stays passive and defensive: no traffic to the organisation's hosts outside the opt-in active mode, no hack-back
- [ ] Scope-gated: acts only on verified domains / declared products, findings outside scope are dropped
- [ ] Every commit is signed off for the DCO (`git commit -s`)
- [ ] Docs updated where needed (README, `vigil.example.yaml`, `docs/`, CHANGELOG)
