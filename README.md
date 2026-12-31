# lockvet

Vet your lockfiles for known vulnerabilities before attackers do.

`lockvet` reads the dependency lockfiles you already commit, asks [OSV.dev](https://osv.dev) which pinned versions have published advisories, and gives you a table, JSON, SARIF for GitHub code scanning, or a CycloneDX SBOM. Zero runtime dependencies, Python 3.9+.

```text
$ lockvet scan .
SEVERITY  PACKAGE                   INSTALLED  FIXED    ID                   SUMMARY
critical  Django                    3.2.0      3.2.13   GHSA-2gwj-7jmv-h26r  SQL Injection in Django
critical  ejs                       3.1.6      3.1.7    GHSA-phwq-j96m-2c2q  ejs template injection vulnerability
critical  minimist                  1.2.0      1.2.6    GHSA-xvch-5gv4-984h  Prototype Pollution in minimist
high      lodash                    4.17.15    4.17.21  GHSA-35jh-r3h4-6jhm  Command Injection in lodash
medium    express                   4.17.1     4.19.2   GHSA-rv95-896h-c2vc  Express.js Open Redirect in malformed URLs
...

10 critical, 31 high, 31 medium, 6 low, 2 unknown; 80 vulnerabilities across 10 packages (10 packages scanned, 3 lockfiles)
```

## Why

Dependabot and `npm audit` / `pip-audit` cover one ecosystem each and one workflow each. `lockvet` is a single, auditable tool for a polyglot repo: one command, one exit code, one report format that works in a terminal, in CI, and in GitHub code scanning.

- **Zero runtime dependencies.** Standard library only (`urllib`, `json`, `re`, `argparse`); there is no supply chain to vet inside the vetter.
- **Small enough to read in one sitting.** ~1,200 lines across the package, fully unit-tested with mocked OSV responses plus a live smoke test.
- **Fails closed.** Malformed lockfiles, oversized dependency trees, and broken API responses produce a non-zero exit and an error message, never a half-written report.

## Supported lockfiles

| File | Ecosystem | Notes |
| --- | --- | --- |
| `package-lock.json` | npm | lockfileVersion 1, 2 and 3; workspace source entries skipped |
| `requirements*.txt` | PyPI | pinned `name==version` lines only (`pip freeze` / `pip-compile` output); ranges, editable installs and options are ignored |
| `go.mod` | Go | pinned `require` entries; `replace`, `exclude` and `retract` blocks are ignored |

When given a directory, `lockvet` walks it recursively and skips `.git`, `node_modules`, `vendor`, `.venv`, `dist`, `build`, `target`, and similar dependency/cache/output directories. Pass explicit lockfile paths to restrict the scan.

## Install

```bash
pip install .
# or, isolated:
pipx install .
```

From a clone, for development:

```bash
python -m venv .venv
.venv/Scripts/activate        # Windows
# source .venv/bin/activate   # POSIX
pip install -e ".[dev]"
pytest
```

## Usage

```text
lockvet scan [PATHS ...] [--format table|json|sarif] [-o FILE]
            [--fail-on any|low|medium|high|critical|never]
            [--exclude GLOB] [--ignore ID[,ID...]] [--no-color] [--timeout SECONDS]

lockvet sbom [PATHS ...] [--exclude GLOB] [-o FILE]
```

Use `--exclude` more than once to skip files or directories before parsing:

```bash
lockvet scan . --exclude "examples/**" --exclude "tests/fixtures/**"
```

Both commands use case-sensitive `fnmatch` patterns. Patterns without `/` match a
file or directory name anywhere, including a directory given as an argument.
Patterns with `/` match paths relative to each directory argument, or the path
as supplied for an explicit file. For example, `./go.mod` skips the root file
but keeps `sub/go.mod`. Use `/` on
all platforms and quote patterns so the shell leaves them intact. `*` can match
across `/`. If no supported lockfiles remain, the command exits with status 2.

### Examples

```bash
# Human report for the current directory (default: fail on high or critical)
lockvet scan .

# Machine-readable report for a script
lockvet scan package-lock.json --format json > report.json

# GitHub code scanning artifact, never failing the build on findings
lockvet scan . --format sarif -o lockvet.sarif --fail-on never

# CycloneDX 1.5 SBOM of everything pinned in your lockfiles
lockvet sbom . -o sbom.json

# Scope a noisy repo to one lockfile and mute a reviewed advisory by CVE or GHSA ID
lockvet scan services/api/requirements.txt --ignore CVE-2021-23337
```

### Exit codes

| Code | Meaning |
| --- | --- |
| `0` | Clean, or no finding at or above `--fail-on` |
| `1` | At least one finding at or above `--fail-on` |
| `2` | Error: missing/unsupported/malformed lockfile, OSV API failure, or unwritable output path |

`--fail-on` accepts `any`, `low`, `medium`, `high`, `critical`, or `never`. The default is `high`. Findings with unknown severity never trip a severity threshold; use `--fail-on any` to fail on them.

### JSON report shape

```json
{
  "tool": { "name": "lockvet", "version": "0.1.0" },
  "scannedFiles": ["package-lock.json"],
  "packagesScanned": 4,
  "ignoredIds": [],
  "counts": { "unknown": 0, "low": 0, "medium": 1, "high": 1, "critical": 0 },
  "vulnerabilities": [
    {
      "id": "GHSA-35jh-r3h4-6jhm",
      "aliases": ["CVE-2021-23337"],
      "summary": "Command Injection in lodash",
      "severity": "high",
      "cvssScore": 7.2,
      "package": { "name": "lodash", "version": "4.17.15", "ecosystem": "npm" },
      "locations": ["package-lock.json"],
      "fixedVersions": ["4.17.21"],
      "nextFixed": "4.17.21",
      "references": ["https://github.com/advisories/GHSA-35jh-r3h4-6jhm"]
    }
  ]
}
```

If anything goes wrong, the report goes to stderr and the process exits `2`, so `report.json` staying empty is a reliable failure signal.

## GitHub Actions

The repo ships a composite action in `action.yml`:

```yaml
name: lockvet

on: [push, pull_request]

jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4

      # Fail the job on high/critical findings and print the table to the log
      - uses: 51scythe/lockvet@v0.1.0
        with:
          path: .

      # Or upload results to GitHub code scanning (Security -> Code scanning alerts)
      - uses: 51scythe/lockvet@v0.1.0
        with:
          path: .
          format: sarif
          output: lockvet.sarif
          fail-on: never

      - uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: lockvet.sarif
```

Action inputs: `path` (default `.`), `fail-on` (default `high`), `format` (default `table`), `output` (optional file), `ignore` (optional comma-separated IDs).

## How it works

1. **Discover** supported lockfiles under the given paths (`discovery.py`).
2. **Parse** each into `(name, version, ecosystem, source, line)` records (`parsers/`). JSON and line-oriented parsers record the lockfile path and, where the format allows, the line number.
3. **Normalize and aggregate** package names the way the registries do (PyPI PEP 503, npm lowercase) and deduplicate packages across lockfiles while keeping every location (`analyze.py`).
4. **Query** `POST /v1/querybatch` in chunks of 500 queries, with retry/backoff on 429 and 5xx (`osv.py`).
5. **Resolve details** with `GET /v1/vulns/{id}` (cached), skipping withdrawn records. Severity comes from the OSV record's `database_specific.severity` when present, otherwise from a CVSS v3 base-score calculation implemented in `cvss.py`. Fixed versions are extracted from `affected[].ranges[].events[].fixed`; `nextFixed` is the lowest fixed version greater than the installed one using the comparator in `version.py`.
6. **Merge duplicates.** The same advisory appears as GHSA-, PYSEC-, GO-, and vendor records sharing CVE aliases. Findings for the same package that share any ID are collapsed into the highest-severity record; the other IDs become aliases, so `--ignore` works with any of them.
7. **Render** table, JSON, SARIF 2.1.0, or CycloneDX 1.5 (`report.py`) and set the exit code from `--fail-on` (`cli.py`).

## Limitations and design notes

- **Lockfiles only.** Unpinned requirements and ranges are not resolved; the tool reports what you actually ship. `poetry.lock`, `uv.lock`, `Pipfile.lock`, `Cargo.lock`, and `Gemfile.lock` are not parsed yet (see roadmap).
- **Advisory data is only as good as OSV.** Some ecosystems (notably PYSEC and Go) publish records without severity metadata; those show as `unknown` rather than being guessed. Two `unknown` findings in the demo are examples.
- **`nextFixed` can jump major versions.** OSV ranges are per-branch: if the only fix on record is `4.2.26` for a `3.2` install, that is what the column shows. Treat it as "a version where this advisory is fixed", not an upgrade recommendation; read the advisory before bumping.
- **Scope limits are defensive.** A lockfile with more than 50,000 entries, or a v1 npm tree nested deeper than 64 levels, is rejected with exit code 2 instead of being processed.
- **Duplicate advisories.** OSV aggregates feeds (GHSA, PYSEC, GO, BIT, vendors), so one CVE can arrive as several records with different severity metadata. lockvet merges records that share any ID per package; see [docs/severity-and-duplicates.md](docs/severity-and-duplicates.md) for the numbers and the limits of that approach.
- **Network.** Only `api.osv.dev` is contacted. Scans need network access; there is no offline database mode yet.
- **Recursive scans include test fixtures.** Running `lockvet scan .` at this repo's root will find the intentionally vulnerable files under `examples/` and `tests/fixtures/`. Point it at real lockfiles in CI.

## Development

```bash
pytest                                   # unit tests (mocked OSV, no network)
LOCKVET_LIVE=1 pytest tests/test_live_osv.py   # one live smoke test against api.osv.dev
lockvet scan examples/vulnerable-app --fail-on never   # demo of the report
```

Layout:

```text
src/lockvet/
  cli.py          argument parsing, output wiring, exit codes
  discovery.py    find and classify lockfiles, skip vendor trees
  parsers/        npm.py, requirements.py, gomod.py
  osv.py          OSV client: batching, retries, caching, validation
  analyze.py      aggregation, duplicate merging, finding construction
  cvss.py         CVSS v3 base score -> severity
  version.py      version comparator for fix-version selection
  report.py       table / JSON / SARIF / CycloneDX renderers
  models.py       dataclasses shared across modules
  errors.py       LockfileError
tests/            pytest suite + fixture lockfiles
examples/         intentionally vulnerable demo project (npm + pip + Go)
action.yml        composite GitHub Action
```

## Roadmap

- `poetry.lock`, `uv.lock`, `Pipfile.lock`, `Cargo.lock`, `Gemfile.lock` parsers
- `--exclude` globs and a `.lockvet.toml` project config
- Optional in-repo cache and offline mode
- `--quiet` / GitHub Actions annotations (`::error file=...`) output format

## License

MIT. See [LICENSE](LICENSE). Vulnerability data is served by [OSV.dev](https://osv.dev).
