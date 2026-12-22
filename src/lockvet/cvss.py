"""Severity resolution for OSV records: database severity text or CVSS v3 math."""

from __future__ import annotations

import math
from typing import Dict, Optional, Tuple

_AV = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}
_AC = {"L": 0.77, "H": 0.44}
_UI = {"N": 0.85, "R": 0.62}
_CIA = {"H": 0.56, "L": 0.22, "N": 0.0}
_PR_UNCHANGED = {"N": 0.85, "L": 0.62, "H": 0.27}
_PR_CHANGED = {"N": 0.85, "L": 0.68, "H": 0.5}

_DB_SEVERITY = {
    "low": "low",
    "negligible": "low",
    "moderate": "medium",
    "medium": "medium",
    "high": "high",
    "important": "high",
    "critical": "critical",
}


def severity_from_score(score: Optional[float]) -> str:
    if score is None:
        return "unknown"
    if score >= 9.0:
        return "critical"
    if score >= 7.0:
        return "high"
    if score >= 4.0:
        return "medium"
    if score > 0.0:
        return "low"
    return "unknown"


def score_from_vector(vector: str) -> Optional[float]:
    """Compute the CVSS v3.x base score from a vector string, or None if unsupported."""
    if not isinstance(vector, str):
        return None
    prefix, _, remainder = vector.partition("/")
    if not prefix.startswith("CVSS:3"):
        return None
    metrics: Dict[str, str] = {}
    for part in remainder.split("/"):
        key, sep, value = part.partition(":")
        if sep:
            metrics[key] = value
    try:
        av = _AV[metrics["AV"]]
        ac = _AC[metrics["AC"]]
        ui = _UI[metrics["UI"]]
        scope_changed = metrics["S"] == "C"
        pr_table = _PR_CHANGED if scope_changed else _PR_UNCHANGED
        pr = pr_table[metrics["PR"]]
        c = _CIA[metrics["C"]]
        i = _CIA[metrics["I"]]
        a = _CIA[metrics["A"]]
    except KeyError:
        return None

    iss = 1.0 - (1.0 - c) * (1.0 - i) * (1.0 - a)
    if scope_changed:
        impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15
    else:
        impact = 6.42 * iss
    exploitability = 8.22 * av * ac * pr * ui

    if impact <= 0.0:
        return 0.0
    if scope_changed:
        raw = min(1.08 * (impact + exploitability), 10.0)
    else:
        raw = min(impact + exploitability, 10.0)
    return _roundup(raw)


def _roundup(value: float) -> float:
    # CVSS v3.1 spec, Appendix A: round up to one decimal without float drift.
    return math.ceil(round(value * 10, 6)) / 10


def _database_severity(vuln: dict) -> Optional[str]:
    candidates = []
    top = vuln.get("database_specific")
    if isinstance(top, dict):
        candidates.append(top.get("severity"))
    for affected in vuln.get("affected") or []:
        if not isinstance(affected, dict):
            continue
        db = affected.get("database_specific")
        if isinstance(db, dict):
            candidates.append(db.get("severity"))
        eco = affected.get("ecosystem_specific")
        if isinstance(eco, dict) and eco.get("severity") and eco["severity"] not in ("unknown",):
            candidates.append(eco.get("severity"))
    for candidate in candidates:
        if not isinstance(candidate, str):
            continue
        mapped = _DB_SEVERITY.get(candidate.strip().lower())
        if mapped:
            return mapped
    return None


def _cvss_v3_score(vuln: dict) -> Optional[float]:
    for entry in vuln.get("severity") or []:
        if not isinstance(entry, dict):
            continue
        if entry.get("type") not in ("CVSS_V3", "CVSS_V3_1", "CVSS_V3_0"):
            continue
        score = score_from_vector(entry.get("score", ""))
        if score is not None:
            return score
    return None


def severity_from_vuln(vuln: dict) -> Tuple[str, Optional[float]]:
    """Return (severity tier, CVSS v3 base score if available)."""
    score = _cvss_v3_score(vuln)
    db = _database_severity(vuln)
    if db is not None:
        return db, score
    if score is not None:
        return severity_from_score(score), score
    return "unknown", None
