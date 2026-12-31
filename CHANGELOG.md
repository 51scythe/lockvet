# Changelog

All notable changes to this project are documented in this file.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/);
this project uses [Semantic Versioning](https://semver.org/).

## Unreleased

### Added

- `lockvet scan` and `lockvet sbom` accept repeated `--exclude GLOB` options to skip files and directories before parsing.

## [0.1.0] - 2026-12-22

### Added

- `lockvet scan` command for `package-lock.json` (v1/v2/v3), pinned `requirements*.txt`, and `go.mod`.
- Batch vulnerability lookup against OSV.dev with retry/backoff, detail caching, and response validation.
- Severity resolution from `database_specific.severity` with CVSS v3 base-score computation as fallback.
- Fix-version extraction (`fixedVersions`, `nextFixed`) with a dependency-free version comparator.
- Cross-database duplicate merging: GHSA/PYSEC/GO records sharing aliases collapse into one finding.
- Output formats: terminal table (ANSI colors on TTY), JSON, SARIF 2.1.0 for GitHub code scanning.
- `lockvet sbom` command emitting CycloneDX 1.5 JSON with package URLs for npm, PyPI, and Go.
- `--fail-on` severity gate, repeatable `--ignore` by ID or alias, `-o/--output`.
- Composite GitHub Action (`action.yml`) and CI workflow with Python 3.9/3.12/3.13 matrix and live OSV smoke test.
- 63 unit tests with fixture lockfiles and a fake OSV transport; one live smoke test gated by `LOCKVET_LIVE=1`.

[0.1.0]: https://github.com/51scythe/lockvet/releases/tag/v0.1.0
