"""Turn parsed dependencies + OSV data into a deduplicated, sorted Report."""

from __future__ import annotations

import re
from dataclasses import replace
from functools import cmp_to_key
from typing import Dict, Iterable, List, Optional, Sequence, Set, Tuple

from lockvet.cvss import severity_from_vuln
from lockvet.models import (
    SEVERITY_RANK,
    Dependency,
    Finding,
    Package,
    Report,
)
from lockvet.osv import OsvClient
from lockvet.version import compare_versions


def canonical_name(ecosystem: str, name: str) -> str:
    """Normalize a package name the way its ecosystem registry does."""
    if ecosystem == "PyPI":
        return re.sub(r"[-_.]+", "-", name).lower()
    if ecosystem == "npm":
        return name.lower()
    return name


def aggregate(dependencies: Iterable[Dependency]) -> List[Package]:
    buckets: Dict[Tuple[str, str, str], dict] = {}
    for dep in dependencies:
        key = (dep.ecosystem, canonical_name(dep.ecosystem, dep.name), dep.version)
        bucket = buckets.get(key)
        if bucket is None:
            bucket = {"name": dep.name, "locations": set()}
            buckets[key] = bucket
        bucket["locations"].add(dep.location)
    packages = [
        Package(
            name=bucket["name"],
            version=version,
            ecosystem=ecosystem,
            locations=tuple(sorted(bucket["locations"])),
        )
        for (ecosystem, _, version), bucket in buckets.items()
    ]
    packages.sort(key=lambda p: (p.ecosystem.lower(), p.name.lower(), p.name, p.version))
    return packages


def analyze(
    dependencies: Sequence[Dependency],
    client: OsvClient,
    ignore: Iterable[str] = (),
) -> Report:
    scanned_files = tuple(sorted({dep.source for dep in dependencies}))
    ignore_set: Set[str] = {value.strip().upper() for value in ignore if value.strip()}
    packages = aggregate(dependencies)
    if not packages:
        return Report(scanned_files, 0, (), tuple(sorted(ignore_set)))

    query_keys = [
        (pkg.ecosystem, canonical_name(pkg.ecosystem, pkg.name), pkg.version) for pkg in packages
    ]
    matches = client.query_packages(query_keys)

    raw: List[Finding] = []
    for pkg, key in zip(packages, query_keys):
        for vuln_id in matches.get(key, []):
            vuln = client.get_vuln(vuln_id)
            if vuln.get("withdrawn"):
                continue
            raw.append(_describe(vuln, pkg))

    findings: List[Finding] = []
    for finding in _merge_duplicates(raw):
        ids = {finding.vuln_id.upper(), *(alias.upper() for alias in finding.aliases)}
        if ids & ignore_set:
            continue
        findings.append(finding)

    findings.sort(
        key=lambda f: (
            -SEVERITY_RANK.get(f.severity, 0),
            -(f.score if f.score is not None else -1.0),
            f.package_name.lower(),
            f.package_version,
            f.vuln_id,
        )
    )
    return Report(
        scanned_files=scanned_files,
        packages_scanned=len(packages),
        findings=tuple(findings),
        ignored_ids=tuple(sorted(ignore_set)),
    )


def _merge_duplicates(findings: Sequence[Finding]) -> List[Finding]:
    """Collapse records that describe the same advisory for the same package.

    The same vulnerability shows up as GHSA-, PYSEC- and GO- records that share
    CVE aliases; without this a Django pin reports the same bug two or three
    times. The highest-severity record wins; the other record IDs are kept as
    aliases so --ignore and the JSON output still see them.
    """
    by_package: Dict[Tuple[str, str, str], List[Finding]] = {}
    for finding in findings:
        package_key = (
            finding.ecosystem,
            canonical_name(finding.ecosystem, finding.package_name),
            finding.package_version,
        )
        by_package.setdefault(package_key, []).append(finding)

    merged: List[Finding] = []
    for package_key in sorted(by_package):
        ordered = sorted(
            by_package[package_key],
            key=lambda f: (
                -SEVERITY_RANK.get(f.severity, 0),
                -(f.score if f.score is not None else -1.0),
                f.vuln_id,
            ),
        )
        owners: List[Finding] = []
        owner_by_id: Dict[str, int] = {}
        for finding in ordered:
            ids = [finding.vuln_id, *finding.aliases]
            hit = next((owner_by_id[i.upper()] for i in ids if i.upper() in owner_by_id), None)
            if hit is None:
                index = len(owners)
                owners.append(finding)
                for identifier in ids:
                    owner_by_id.setdefault(identifier.upper(), index)
                continue
            owner = owners[hit]
            extra = [
                identifier
                for identifier in ids
                if identifier != owner.vuln_id and identifier not in owner.aliases
            ]
            if extra:
                owners[hit] = replace(owner, aliases=tuple((*owner.aliases, *extra)))
            for identifier in ids:
                owner_by_id.setdefault(identifier.upper(), hit)
        merged.extend(owners)
    return merged


def _describe(vuln: dict, pkg: Package) -> Finding:
    vuln_id = str(vuln.get("id", ""))
    aliases = tuple(
        dict.fromkeys(
            alias for alias in (vuln.get("aliases") or []) if isinstance(alias, str) and alias and alias != vuln_id
        )
    )
    summary = vuln.get("summary")
    if not isinstance(summary, str) or not summary.strip():
        details = vuln.get("details")
        first_line = details.strip().splitlines()[0] if isinstance(details, str) and details.strip() else ""
        summary = first_line or vuln_id
    summary = " ".join(summary.split())

    severity, score = severity_from_vuln(vuln)
    fixed = _fixed_versions(vuln, pkg.ecosystem, pkg.name)
    next_fixed = next((version for version in fixed if compare_versions(version, pkg.version) > 0), None)

    references = []
    for ref in vuln.get("references") or []:
        if isinstance(ref, dict) and isinstance(ref.get("url"), str) and ref["url"].strip():
            references.append(ref["url"].strip())
    references = list(dict.fromkeys(references))[:5]

    return Finding(
        vuln_id=vuln_id,
        aliases=aliases,
        summary=summary,
        severity=severity,
        score=score,
        package_name=pkg.name,
        package_version=pkg.version,
        ecosystem=pkg.ecosystem,
        locations=pkg.locations,
        fixed_versions=fixed,
        next_fixed=next_fixed,
        references=tuple(references),
    )


def _fixed_versions(vuln: dict, ecosystem: str, name: str) -> Tuple[str, ...]:
    canonical = canonical_name(ecosystem, name)
    matched: Set[str] = set()
    fallback: Set[str] = set()
    for affected in vuln.get("affected") or []:
        if not isinstance(affected, dict):
            continue
        package = affected.get("package") or {}
        pkg_eco = package.get("ecosystem")
        pkg_name = package.get("name")
        target = fallback
        if isinstance(pkg_name, str) and canonical_name(str(pkg_eco or ecosystem), pkg_name) == canonical:
            target = matched
        for rng in affected.get("ranges") or []:
            if not isinstance(rng, dict):
                continue
            for event in rng.get("events") or []:
                if isinstance(event, dict) and isinstance(event.get("fixed"), str) and event["fixed"]:
                    target.add(event["fixed"])
    chosen = matched or fallback
    return tuple(sorted(chosen, key=cmp_to_key(compare_versions)))
