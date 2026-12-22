"""Shared data types for lockvet."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Optional, Tuple

# Severity tiers, lowest to highest. "unknown" sits below "low" so it never
# trips a numeric threshold but still shows up in output.
SEVERITY_ORDER = ("unknown", "low", "medium", "high", "critical")
SEVERITY_RANK = {name: index for index, name in enumerate(SEVERITY_ORDER)}


@dataclass(frozen=True)
class Dependency:
    """One pinned package occurrence found in a lockfile."""

    name: str
    version: str
    ecosystem: str
    source: str
    line: Optional[int] = None

    @property
    def location(self) -> str:
        if self.line is None:
            return self.source
        return f"{self.source}:{self.line}"


@dataclass(frozen=True)
class Package:
    """A dependency deduplicated across every lockfile scanned."""

    name: str
    version: str
    ecosystem: str
    locations: Tuple[str, ...]


@dataclass(frozen=True)
class Finding:
    """A known vulnerability affecting one pinned package."""

    vuln_id: str
    aliases: Tuple[str, ...]
    summary: str
    severity: str
    score: Optional[float]
    package_name: str
    package_version: str
    ecosystem: str
    locations: Tuple[str, ...]
    fixed_versions: Tuple[str, ...]
    next_fixed: Optional[str]
    references: Tuple[str, ...]


@dataclass
class Report:
    """Everything a scan produces, independent of output format."""

    scanned_files: Tuple[str, ...]
    packages_scanned: int
    findings: Tuple[Finding, ...]
    ignored_ids: Tuple[str, ...]

    def counts(self) -> dict:
        counts = {name: 0 for name in SEVERITY_ORDER}
        for finding in self.findings:
            counts[finding.severity] = counts.get(finding.severity, 0) + 1
        return counts
