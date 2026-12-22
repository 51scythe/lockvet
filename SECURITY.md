# Security Policy

## Reporting a vulnerability in lockvet

Please report security issues privately through GitHub's
[private vulnerability reporting](https://docs.github.com/en/code-security/security-advisories/guidance-on-reporting-and-writing-information-about-vulnerabilities/privately-reporting-a-security-vulnerability)
on this repository (Security -> Report a vulnerability). Do not open a public issue for a
vulnerability report.

Include:

- lockvet version and Python version
- the lockfile (or a minimal reproducer) that triggers the issue
- what happens vs. what should happen
- impact: crash, hang, wrong output, resource exhaustion, unexpected network access

You can expect an initial response within 7 days.

## Scope

In scope:

- Parsing bugs triggered by crafted lockfiles (crashes, hangs, unbounded memory use)
- Incorrect vulnerability matching or severity reporting
- Command or argument injection through lockfile contents
- Network requests to hosts other than `api.osv.dev`

Out of scope:

- Advisories in *your* dependencies (report those upstream; lockvet exists to surface them)
- Findings that require a compromised OS account, modified installed package, or MITM of HTTPS traffic
- The intentionally outdated packages under `examples/` and `tests/fixtures/`

## Handling notes for users

- lockvet only reads the paths you pass it and only talks to `https://api.osv.dev`.
- Reports never execute code from the scanned project.
- `--format sarif -o lockvet.sarif` writes a file only when the scan succeeded.
