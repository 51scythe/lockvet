"""Live OSV smoke test. Run with LOCKVET_LIVE=1 (CI does this on Linux)."""

import os
from pathlib import Path

import pytest

from lockvet.analyze import analyze
from lockvet.discovery import discover
from lockvet.osv import OsvClient
from lockvet.parsers import parse_file

pytestmark = pytest.mark.skipif(
    not os.environ.get("LOCKVET_LIVE"),
    reason="set LOCKVET_LIVE=1 to run tests that call api.osv.dev",
)


def test_live_scan_of_example_project():
    example = Path(__file__).resolve().parent.parent / "examples" / "vulnerable-app"
    dependencies = []
    for path, kind, source in discover([str(example)]):
        dependencies.extend(parse_file(path, kind, source))

    report = analyze(dependencies, OsvClient(timeout=30))
    assert report.packages_scanned >= 5
    by_name = {}
    for finding in report.findings:
        by_name.setdefault(finding.package_name.lower(), []).append(finding)

    assert "lodash" in by_name
    assert any(f.next_fixed == "4.17.21" for f in by_name["lodash"])
    assert all(f.severity in ("low", "medium", "high", "critical", "unknown") for f in report.findings)
    # The example pins known-vulnerable versions, so the scan must not come back clean.
    assert report.counts()["high"] + report.counts()["critical"] + report.counts()["medium"] >= 1
