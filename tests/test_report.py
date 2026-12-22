import json

from lockvet.models import Finding, Package, Report
from lockvet.report import (
    build_cyclonedx,
    build_sarif,
    package_url,
    render_json,
    render_table,
    report_to_dict,
    summarize,
    threshold_failed,
)

FINDINGS = (
    Finding(
        vuln_id="GHSA-35jh-r3h4-6jhm",
        aliases=("CVE-2021-23337",),
        summary="Command Injection in lodash",
        severity="high",
        score=7.1,
        package_name="lodash",
        package_version="4.17.15",
        ecosystem="npm",
        locations=("app/package-lock.json", "requirements.txt:12"),
        fixed_versions=("4.17.21",),
        next_fixed="4.17.21",
        references=("https://github.com/advisories/GHSA-35jh-r3h4-6jhm",),
    ),
    Finding(
        vuln_id="GHSA-aaaa-bbbb-cccc",
        aliases=(),
        summary="A very long summary " * 8,
        severity="critical",
        score=9.8,
        package_name="tiny",
        package_version="1.0.0",
        ecosystem="npm",
        locations=("requirements.txt:12",),
        fixed_versions=(),
        next_fixed=None,
        references=(),
    ),
)

REPORT = Report(
    scanned_files=("app/package-lock.json", "requirements.txt"),
    packages_scanned=10,
    findings=FINDINGS,
    ignored_ids=(),
)
CLEAN = Report(scanned_files=("package-lock.json",), packages_scanned=3, findings=(), ignored_ids=())


def test_summarize():
    text = summarize(REPORT)
    assert "1 critical, 1 high" in text
    assert "2 vulnerabilities across 2 packages" in text
    assert "10 packages scanned, 2 lockfiles" in text
    assert summarize(CLEAN) == "no known vulnerabilities; 3 packages scanned across 1 lockfile"


def test_table_plain_and_colored():
    plain = render_table(REPORT, color=False)
    assert "SEVERITY" in plain and "PACKAGE" in plain
    assert "GHSA-35jh-r3h4-6jhm" in plain
    assert "\x1b[" not in plain
    assert "1 critical, 1 high" in plain
    # Long summaries are truncated, never break the column cap.
    assert "..." in plain

    colored = render_table(REPORT, color=True)
    assert "\x1b[" in colored
    # Visible text is identical once ANSI escapes are stripped.
    import re

    stripped = re.sub(r"\x1b\[[0-9;]*m", "", colored)
    assert stripped == render_table(REPORT, color=False)

    clean = render_table(CLEAN)
    assert clean == "No known vulnerabilities found (3 packages scanned, 1 lockfile)."


def test_json_report_round_trip():
    data = json.loads(render_json(REPORT))
    assert data["tool"]["name"] == "lockvet"
    assert data["packagesScanned"] == 10
    assert data["counts"]["high"] == 1 and data["counts"]["critical"] == 1
    assert len(data["vulnerabilities"]) == 2
    first = data["vulnerabilities"][0]
    assert first["id"] == "GHSA-35jh-r3h4-6jhm"
    assert first["package"] == {"name": "lodash", "version": "4.17.15", "ecosystem": "npm"}
    assert first["cvssScore"] == 7.1
    assert first["nextFixed"] == "4.17.21"
    assert report_to_dict(REPORT)["scannedFiles"] == ["app/package-lock.json", "requirements.txt"]


def test_sarif_structure():
    sarif = build_sarif(REPORT)
    assert sarif["version"] == "2.1.0"
    run = sarif["runs"][0]
    driver = run["tool"]["driver"]
    assert driver["name"] == "lockvet"
    assert [rule["id"] for rule in driver["rules"]] == ["GHSA-35jh-r3h4-6jhm", "GHSA-aaaa-bbbb-cccc"]
    assert driver["rules"][0]["properties"]["security-severity"] == "7.1"
    assert driver["rules"][0]["helpUri"] == "https://github.com/advisories/GHSA-35jh-r3h4-6jhm"
    assert driver["rules"][1]["properties"]["security-severity"] == "9.8"
    # Without a CVSS score, the fallback keeps the finding in its severity band.
    unscored = Finding(
        vuln_id="OSV-no-score",
        aliases=(),
        summary="No score available",
        severity="high",
        score=None,
        package_name="x",
        package_version="1.0.0",
        ecosystem="npm",
        locations=("package-lock.json",),
        fixed_versions=(),
        next_fixed=None,
        references=(),
    )
    rule = build_sarif(Report(("package-lock.json",), 1, (unscored,), ()))["runs"][0]["tool"]["driver"]["rules"][0]
    assert rule["properties"]["security-severity"] == "8.0"

    results = run["results"]
    assert [r["level"] for r in results] == ["error", "error"]
    assert all(r["ruleIndex"] == i for i, r in enumerate(results))
    locations = results[0]["locations"]
    assert locations[0]["physicalLocation"]["artifactLocation"]["uri"] == "app/package-lock.json"
    assert "region" not in locations[0]["physicalLocation"]
    assert locations[1]["physicalLocation"]["region"]["startLine"] == 12
    assert "Fixed in 4.17.21" in results[0]["message"]["text"]
    assert "CVE-2021-23337" in results[0]["message"]["text"]


def test_sarif_on_clean_report():
    sarif = build_sarif(CLEAN)
    assert sarif["runs"][0]["results"] == []
    assert sarif["runs"][0]["tool"]["driver"]["rules"] == []


def test_threshold_failed():
    assert threshold_failed(REPORT, "any") is True
    assert threshold_failed(REPORT, "critical") is True
    assert threshold_failed(REPORT, "never") is False
    assert threshold_failed(CLEAN, "any") is False
    only_high = Report(("x",), 1, (FINDINGS[0],), ())
    assert threshold_failed(only_high, "high") is True
    assert threshold_failed(only_high, "critical") is False
    assert threshold_failed(only_high, "medium") is True


def test_package_urls():
    assert package_url(Package("lodash", "4.17.15", "npm", ())) == "pkg:npm/lodash@4.17.15"
    assert package_url(Package("@scope/name", "2.1.0", "npm", ())) == "pkg:npm/%40scope/name@2.1.0"
    assert package_url(Package("Django", "3.2.0", "PyPI", ())) == "pkg:pypi/django@3.2.0"
    assert package_url(Package("golang.org/x/text", "v0.3.6", "Go", ())) == "pkg:golang/golang.org/x/text@v0.3.6"


def test_cyclonedx_bom():
    packages = [
        Package("golang.org/x/text", "v0.3.6", "Go", ("go.mod:6",)),
        Package("Django", "3.2.0", "PyPI", ("requirements.txt:3",)),
        Package("lodash", "4.17.15", "npm", ("package-lock.json",)),
    ]
    bom = build_cyclonedx(packages, "2026-01-01T00:00:00Z")
    assert bom["bomFormat"] == "CycloneDX"
    assert bom["specVersion"] == "1.5"
    assert bom["metadata"]["timestamp"] == "2026-01-01T00:00:00Z"
    refs = [c["purl"] for c in bom["components"]]
    assert refs == [
        "pkg:golang/golang.org/x/text@v0.3.6",
        "pkg:npm/lodash@4.17.15",
        "pkg:pypi/django@3.2.0",
    ]
    assert all(c["type"] == "library" and c["bom-ref"] == c["purl"] for c in bom["components"])
