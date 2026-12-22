# Severity and duplicate advisories: what a first scan taught me

*A short engineering note from building [lockvet](../README.md). Numbers are from a scan of `examples/vulnerable-app` on 2026-12-22.*

When I first pointed lockvet at the demo project (three lockfiles, ten pinned packages), the table came back with **130 vulnerabilities across 10 packages**, of which **41 had unknown severity**. That looked wrong, and it was: a dependency scanner that reports the same Django bug three times and calls the same bug both "critical" and "unknown" is not usable in CI.

This note explains where those numbers came from, how lockvet resolves severity and merges records now, and what it still cannot fix.

## Where the records come from

lockvet does not ship its own advisory database. It asks [OSV.dev](https://osv.dev), which aggregates per-ecosystem and per-vendor feeds:

| Record prefix | Source | Severity metadata |
| --- | --- | --- |
| `GHSA-` | GitHub Advisory Database | `database_specific.severity` and/or a CVSS v3 vector |
| `PYSEC-` | PyPA advisory database | usually none (details and references only) |
| `GO-` | Go vulnerability database (`vuln.go.dev`) | usually none |
| `BIT-` | Bitnami/VMware feed | varies |
| vendor IDs | e.g. Snyk, GitHub-reviewed | varies |

The same CVE is often published by several of these feeds at once, each under its own record ID, all listing each other's IDs in an `aliases` array. `POST /v1/querybatch` returns every matching record, so a vulnerable Django pin comes back as a GHSA record, a PYSEC record, a BIT record, and so on.

In the first version of lockvet that meant:

- **Count inflation.** 130 findings for 10 packages, many describing the same underlying bug.
- **Contradictory severity.** The GHSA record for a Django CVE carried a CVSS vector and came out `critical`; its PYSEC sibling carried no severity metadata and came out `unknown`. Same bug, two lines, two answers.
- **Broken `--ignore`.** If you ignored the CVE or the GHSA ID you had seen in a writeup, the PYSEC record slipped through and the finding stayed in the report.

## Severity: don't guess when the data is missing

Severity is resolved in `cvss.py`:

1. If any record carries a recognizable `database_specific.severity` (or `ecosystem_specific.severity`) value, map it: `low`/`negligible` → `low`, `moderate`/`medium` → `medium`, `high`/`important` → `high`, `critical` → `critical`.
2. Otherwise, if the record has a CVSS v3.x vector in `severity[]`, compute the base score with the CVSS v3.1 formula (implemented directly, including the Roundup rule) and band it: ≥ 9.0 critical, ≥ 7.0 high, ≥ 4.0 medium, > 0 low.
3. Otherwise the severity is `unknown` — honestly reported, never guessed. Records with only a CVSS v4 vector also land here for now, because OSV's `severity` entries for CVSS v4 are not scored yet.

The CVSS math is unit-tested against published scores (e.g. `AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H` → 9.8, `AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N` → 6.1) rather than a lookup library, because lockvet has no runtime dependencies.

Note that `unknown` is not the same as harmless. A finding with unknown severity still appears in the table and the SARIF output; it just never trips `--fail-on high`, since there is no evidence it reaches that band. `--fail-on any` catches it if you want that.

## Merging duplicates by alias

After all records for all packages are fetched and withdrawn records are skipped, `analyze.py::_merge_duplicates` runs **per package** (same ecosystem, normalized name, same installed version):

1. Sort the package's findings by severity descending, then CVSS score descending, then ID. The strongest record becomes the owner.
2. Walk the rest in that order. If a record shares *any* ID with an existing owner — its own ID or any alias, case-insensitive — it is merged into that owner: its additional IDs are appended to the owner's `aliases`, and nothing else from the weaker record is kept. Otherwise it becomes a new owner.
3. Downstream, `--ignore` checks the owner's ID *and* all collected aliases, and JSON output exposes the merged IDs so a human can cross-reference any of them.

Why keep the strongest record wholesale? Because in practice the GHSA record is the one with the CVSS vector, the readable summary, and the cleanest references, while the PYSEC/GO/BIT siblings add IDs and sometimes extra range information but no severity. Taking fields from the strongest record and IDs from the rest avoids cherry-picking fields between feeds that may disagree about affected ranges.

For the demo project this collapsed the report to:

| | Before merge | After merge |
| --- | --- | --- |
| Findings | 130 | 80 |
| Critical | 10 | 10 |
| High | 34 | 31 |
| Medium | 38 | 31 |
| Low | 7 | 6 |
| Unknown | 41 | 2 |

Fifty duplicate records disappeared. Every one of the 41 `unknown` findings except two was the PYSEC/BIT/GO sibling of a GHSA record that *did* carry a severity; once merged, the group inherits the stronger record's severity. The two that remain are Go advisories that were published only without severity metadata.

A concrete merged entry from the JSON report:

```json
{
  "id": "GHSA-2gwj-7jmv-h26r",
  "aliases": ["BIT-django-2022-28346", "CVE-2022-28346", "PYSEC-2022-190"],
  "severity": "critical",
  "package": { "name": "Django", "version": "3.2.0", "ecosystem": "PyPI" },
  "nextFixed": "3.2.13"
}
```

Before merging, the same Django CVE produced a `critical` GHSA line, a `PYSEC-2022-190` line with `unknown` severity, and (for many CVEs) a third `BIT-django-...` line. Now it is one finding, and ignoring `CVE-2022-28346`, `PYSEC-2022-190`, or the GHSA ID all silence it.

## What this does not solve

- **Alias gaps.** Merging relies on records actually sharing an ID. If one feed lists `CVE-XXXX-YYYY` in `aliases` and another omits it, they stay separate findings. The same applies to advisories that were never assigned a CVE.
- **Genuinely unscored advisories.** Two Go findings in the demo are unknown in every record that exists for them. No merging can invent a score; they stay `unknown`.
- **Different fixed versions across feeds.** The merged finding keeps the strongest record's `fixedVersions`. Sibling feeds occasionally list a different fix branch; only the owner's `nextFixed` is shown.
- **Same CVE on different packages.** Merging is scoped per package on purpose: one vulnerability affecting two pinned packages should be two findings with two locations.
- **Fixed `nextFixed` can jump majors.** OSV ranges are per-branch; if the only fix on record is `4.2.26` for a `3.2` install, that is what the column shows. It means "a version where this advisory is fixed", not an upgrade recommendation. Read the advisory before bumping.

## Reproduce it

```bash
pip install -e .
lockvet scan examples/vulnerable-app --format json --fail-on never
```

The counts are a snapshot: OSV is a living database, so rerunning on another day can return more or fewer advisories. The merge logic and severity resolution are covered by `tests/test_analyze.py` and `tests/test_cvss.py` against fixture records, and the live smoke test in `tests/test_live_osv.py` makes sure the real API still has the shape the fixtures assume.

## Follow-ups

- Re-score advisories that only publish a CVSS v4 vector.
- Optional reverse lookup through GitHub's advisory API for records that have a GHSA alias but no severity.
- Cache OSV responses so scans are fast and reproducible within a day (issue #6).
