# Acceptable use policy

Vigil is a defensive tool. This policy states how the maintainers intend it to be used.

## A note on the license

Vigil is released under the Apache License 2.0, which **does not restrict how the software is used**.
This document is a policy statement and a request, not an additional license term, and it does not
change your rights under Apache-2.0. What it describes is, however, largely what the law already
requires: using security tooling against systems you are not authorised to test is illegal in most
jurisdictions regardless of which license the tool carries.

## Permitted use

- Monitoring and assessing domains, systems and software that **you own**, or that you are
  **authorised in writing** by the owner to assess (for example under a signed engagement or a
  published bug bounty scope).
- Research, teaching and development on your own infrastructure or lab environments.

## Not permitted

- Using Vigil, or any modified version, to monitor, profile or assess third parties without their
  written authorisation.
- Removing, bypassing or weakening the scope verification (DNS TXT / `.well-known` proof of control)
  in order to point Vigil at assets you do not control. Depending on where you are, this may be a
  criminal offence, for example unauthorised access to a computer system under art. 615-ter of the
  Italian Criminal Code, or the offences that EU Member States must criminalise under Directive
  2013/40/EU on attacks against information systems, and equivalents elsewhere.
- **Hack-back.** Vigil must not be used or extended to attack, disrupt, access or "counter-strike"
  systems you believe are attacking you. Responses stay inside your own environment; report attacks
  to your CERT/CSIRT, provider or law enforcement.
- Using findings (for example breached accounts) to harass, extort or harm anyone.

## Responsibility

You are responsible for having the authorisation your use requires and for complying with the law
and with the terms of the public data services Vigil queries (crt.sh, CISA, FIRST, Have I Been
Pwned). As stated in sections 7 and 8 of the Apache License 2.0, the software is provided "as is"
and the maintainers and contributors are not liable for how it is used.

If you are unsure whether a use is authorised, it isn't until you have it in writing.
