# Security policy

## Reporting a vulnerability

Please report vulnerabilities privately to **privacy@getkring.com**, the contact in
https://getkring.com/.well-known/security.txt. Do not open a public issue for a security problem.

Helpful in a report:

- what is affected (file and function, or the protocol rule in docs/SPEC.md);
- how to reproduce it, ideally as a test case or a minimal script;
- what an attacker gains, and which attacker (server, circle member, network, someone with an invite link, ...).

We aim to acknowledge your report, keep you informed while we investigate and fix it, and credit you when the fix is
published if you wish.

## Scope

In scope: the code in this repository, including the protocol and cryptography in `packages/kring_core`, the browser
files under `web/`, the signed web release and its loaders, and the iOS and watch crypto files. Design flaws in the
protocol are as welcome as implementation bugs. docs/THREAT-MODEL.md describes what Kring does and does not claim to
protect against.

Issues in Kring's apps, server or website that are not in this repository may also be reported to the same address,
but this repository cannot be used to verify or reproduce them.

## Rules for testing

- Test against your own accounts, circles and devices, or against a local build of this code.
- Do not access, modify or try to decrypt other users' data, and do not test against production users.
- Do not run denial-of-service tests, mass account creation, SMS or push flooding, or social engineering against Kring
  users or staff.
- Do not test third-party services (push, SMS, app stores) through Kring.

## Coordinated disclosure

Please give us reasonable time to fix a problem before you publish details, and coordinate the publication date with us.
We aim to agree a date with you rather than impose one.

We do not currently offer a bug bounty.
