"""Output formats: human table, JSON, SARIF 2.1.0 and CycloneDX SBOM."""

from __future__ import annotations

import json
import urllib.parse
from typing import Dict, List, Sequence, Tuple

from lockvet import __version__
from lockvet.analyze import canonical_name
from lockvet.models import SEVERITY_ORDER, SEVERITY_RANK, Finding, Package, Report

_TOOL_NAME = "lockvet"
_SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
_ANSI = {
    "critical": "\x1b[1;91m",
    "high": "\x1b[31m",
    "medium": "\x1b[33m",
    "low": "\x1b[36m",
    "unknown": "\x1b[2m",
}
_RESET = "\x1b[0m"

# Used only when a record has no CVSS vector: lets GitHub code scanning bucket
# SARIF results into the right severity band.
_SARIF_FALLBACK_SCORE = {"critical": 9.5, "high": 8.0, "medium": 5.5, "low": 2.0}
_SARIF_LEVEL = {"critical": "error", "high": "error", "medium": "warning", "low": "note", "unknown": "note"}


def _plural(count: int, word: str) -> str:
    return f"{count} {word}" if count == 1 else f"{count} {word}s"


def summarize(report: Report) -> str:
    counts = report.counts()
    if not report.findings:
        return (
            f"no known vulnerabilities; {_plural(report.packages_scanned, 'package')} scanned "
            f"across {_plural(len(report.scanned_files), 'lockfile')}"
        )
    parts = [f"{counts[name]} {name}" for name in ("critical", "high", "medium", "low") if counts[name]]
    if counts.get("unknown"):
        parts.append(f"{counts['unknown']} unknown")
    affected_packages = {(f.ecosystem, f.package_name, f.package_version) for f in report.findings}
    vuln_word = "vulnerability" if len(report.findings) == 1 else "vulnerabilities"
    lockfile_word = "lockfile" if len(report.scanned_files) == 1 else "lockfiles"
    text = (
        f"{', '.join(parts)}; {len(report.findings)} {vuln_word} "
        f"across {_plural(len(affected_packages), 'package')} "
        f"({report.packages_scanned} packages scanned, {len(report.scanned_files)} {lockfile_word})"
    )
    if report.ignored_ids:
        text += f"; ignored: {', '.join(report.ignored_ids)}"
    return text


def threshold_failed(report: Report, fail_on: str) -> bool:
    if fail_on == "never":
        return False
    if fail_on == "any":
        return bool(report.findings)
    minimum = SEVERITY_RANK[fail_on]
    return any(SEVERITY_RANK.get(finding.severity, 0) >= minimum for finding in report.findings)


def _truncate(text: str, width: int) -> str:
    text = " ".join(text.split())
    if len(text) <= width:
        return text
    if width <= 3:
        return text[:width]
    return text[: width - 3] + "..."


def render_table(report: Report, color: bool = False) -> str:
    lockfile_word = "lockfile" if len(report.scanned_files) == 1 else "lockfiles"
    if not report.findings:
        return (
            f"No known vulnerabilities found ({report.packages_scanned} packages scanned, "
            f"{len(report.scanned_files)} {lockfile_word})."
        )

    headers = ["SEVERITY", "PACKAGE", "INSTALLED", "FIXED", "ID", "SUMMARY"]
    caps = [9, 26, 13, 13, 22, 48]
    rows: List[List[str]] = [
        [
            finding.severity,
            finding.package_name,
            finding.package_version,
            finding.next_fixed or "-",
            finding.vuln_id,
            finding.summary,
        ]
        for finding in report.findings
    ]
    widths = [
        min(caps[index], max(len(headers[index]), *(len(_truncate(row[index], caps[index])) for row in rows)))
        for index in range(len(headers))
    ]

    lines = ["  ".join(header.ljust(widths[i]) for i, header in enumerate(headers)).rstrip()]
    for finding, row in zip(report.findings, rows):
        cells = []
        for i, value in enumerate(row):
            padded = _truncate(value, widths[i]).ljust(widths[i])
            if i == 0 and color:
                # Pad before adding ANSI codes so columns stay aligned.
                padded = f"{_ANSI.get(finding.severity, '')}{padded}{_RESET}"
            cells.append(padded)
        lines.append("  ".join(cells).rstrip())

    table = "\n".join(lines)
    return f"{table}\n\n{summarize(report)}"


def report_to_dict(report: Report) -> Dict[str, object]:
    return {
        "tool": {"name": _TOOL_NAME, "version": __version__},
        "scannedFiles": list(report.scanned_files),
        "packagesScanned": report.packages_scanned,
        "ignoredIds": list(report.ignored_ids),
        "counts": report.counts(),
        "vulnerabilities": [
            {
                "id": finding.vuln_id,
                "aliases": list(finding.aliases),
                "summary": finding.summary,
                "severity": finding.severity,
                "cvssScore": finding.score,
                "package": {
                    "name": finding.package_name,
                    "version": finding.package_version,
                    "ecosystem": finding.ecosystem,
                },
                "locations": list(finding.locations),
                "fixedVersions": list(finding.fixed_versions),
                "nextFixed": finding.next_fixed,
                "references": list(finding.references),
            }
            for finding in report.findings
        ],
    }


def render_json(report: Report) -> str:
    return json.dumps(report_to_dict(report), indent=2) + "\n"


def _split_location(location: str) -> Tuple[str, int | None]:
    path, sep, maybe_line = location.rpartition(":")
    if sep and maybe_line.isdigit():
        return path, int(maybe_line)
    return location, None


def build_sarif(report: Report) -> dict:
    rules: List[dict] = []
    rule_index: Dict[str, int] = {}
    results: List[dict] = []

    for finding in report.findings:
        if finding.vuln_id not in rule_index:
            rule_index[finding.vuln_id] = len(rules)
            rule = {
                "id": finding.vuln_id,
                "name": finding.vuln_id,
                "shortDescription": {"text": _truncate(finding.summary, 200)},
                "fullDescription": {"text": finding.summary},
                "properties": {"tags": ["security", "vulnerability", finding.ecosystem]},
            }
            score = finding.score
            if score is None:
                score = _SARIF_FALLBACK_SCORE.get(finding.severity)
            if score is not None:
                rule["properties"]["security-severity"] = f"{score:.1f}"
            if finding.references:
                rule["helpUri"] = finding.references[0]
            rules.append(rule)

        message = (
            f"{finding.package_name}@{finding.package_version} ({finding.ecosystem}) "
            f"is affected by {finding.vuln_id}: {finding.summary}"
        )
        if finding.aliases:
            message += f" Aliases: {', '.join(finding.aliases)}."
        if finding.next_fixed:
            message += f" Fixed in {finding.next_fixed}."

        locations = []
        for raw in finding.locations:
            path, line = _split_location(raw)
            location: Dict[str, object] = {"artifactLocation": {"uri": path}}
            if line is not None:
                location["region"] = {"startLine": line}
            locations.append({"physicalLocation": location})

        results.append(
            {
                "ruleId": finding.vuln_id,
                "ruleIndex": rule_index[finding.vuln_id],
                "level": _SARIF_LEVEL.get(finding.severity, "note"),
                "message": {"text": message},
                "locations": locations,
                "properties": {
                    "severity": finding.severity,
                    "package": finding.package_name,
                    "version": finding.package_version,
                    "ecosystem": finding.ecosystem,
                },
            }
        )

    return {
        "$schema": _SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": _TOOL_NAME,
                        "version": __version__,
                        "rules": rules,
                    }
                },
                "results": results,
            }
        ],
    }


def render_sarif(report: Report) -> str:
    return json.dumps(build_sarif(report), indent=2) + "\n"


def package_url(package: Package) -> str:
    ecosystem = package.ecosystem
    name = package.name
    version = urllib.parse.quote(package.version, safe="")
    if ecosystem == "npm":
        if name.startswith("@") and "/" in name:
            scope, _, base = name.partition("/")
            return f"pkg:npm/{urllib.parse.quote(scope, safe='')}/{urllib.parse.quote(base, safe='')}@{version}"
        return f"pkg:npm/{urllib.parse.quote(name, safe='')}@{version}"
    if ecosystem == "PyPI":
        normalized = canonical_name("PyPI", name)
        return f"pkg:pypi/{urllib.parse.quote(normalized, safe='')}@{version}"
    if ecosystem == "Go":
        return f"pkg:golang/{urllib.parse.quote(name, safe='/')}@{version}"
    return f"pkg:generic/{urllib.parse.quote(name, safe='')}@{version}"


def build_cyclonedx(packages: Sequence[Package], timestamp: str) -> dict:
    components = []
    seen = set()
    for package in sorted(packages, key=lambda p: (p.ecosystem.lower(), p.name.lower(), p.name, p.version)):
        purl = package_url(package)
        if purl in seen:
            continue
        seen.add(purl)
        components.append(
            {
                "type": "library",
                "bom-ref": purl,
                "name": package.name,
                "version": package.version,
                "purl": purl,
                "properties": [{"name": "lockvet:ecosystem", "value": package.ecosystem}],
            }
        )
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "version": 1,
        "metadata": {
            "timestamp": timestamp,
            "tools": {
                "components": [
                    {"type": "application", "name": _TOOL_NAME, "version": __version__}
                ]
            },
        },
        "components": components,
    }


def render_cyclonedx(packages: Sequence[Package], timestamp: str) -> str:
    return json.dumps(build_cyclonedx(packages, timestamp), indent=2) + "\n"
