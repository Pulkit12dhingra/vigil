# Security policy

## Reporting a vulnerability

Please **do not open a public issue** for a security problem.

Report it privately through GitHub's private vulnerability reporting: on the repository, open the
**Security** tab and choose **Report a vulnerability**. If that is not available, open a regular issue
asking a maintainer for a private contact, without any details of the problem.

Please include:

- the version or commit you tested,
- what you found and its impact,
- steps to reproduce (a minimal config or proof of concept),
- whether you want to be credited, and how.

## What to expect

Vigil is maintained by volunteers; these are targets, not guarantees.

| Step | Target |
|---|---|
| Acknowledge your report | 3 working days |
| Initial assessment and severity | 10 working days |
| Fix or mitigation for high/critical issues | 30 days |
| Public advisory | after a fix is released, coordinated with you (default 90 days maximum) |

## Scope

In scope: the code in this repository and the official container image built from it, in particular

- bypasses of scope verification (making Vigil act on a domain that is not verified),
- tampering with the audit log that `vigil audit` does not detect,
- leaks of secrets (API keys, tokens) through logs, reports or state,
- injection through data returned by the public sources (crt.sh, KEV, EPSS, HIBP) into reports,
  notifications or the local database,
- container issues such as running as root or writable paths outside `/data`.

Out of scope: vulnerabilities in the third-party services Vigil queries (report those to their
owners), findings that require an attacker who already controls the host or the `vigil.yaml` file,
and denial of service by sending Vigil very large public data.

## Safe harbor

We will not pursue or support legal action against anyone who, in good faith, researches and reports a
vulnerability in Vigil under this policy: testing only against your own installation, not accessing or
modifying other people's data, not degrading third-party services (including the public data sources),
and giving us reasonable time to fix the issue before disclosure. This covers Vigil itself; it cannot
authorise testing of systems owned by others.
