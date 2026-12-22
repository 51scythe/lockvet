from lockvet.analyze import aggregate, analyze, canonical_name
from lockvet.models import Dependency

LODASH_ID = "GHSA-35jh-r3h4-6jhm"

LODASH_VULN = {
    "id": LODASH_ID,
    "aliases": ["CVE-2021-23337"],
    "summary": "Command Injection in lodash",
    "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H"}],
    "database_specific": {"severity": "HIGH"},
    "affected": [
        {
            "package": {"ecosystem": "npm", "name": "lodash"},
            "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "4.17.21"}]}],
        }
    ],
    "references": [
        {"type": "ADVISORY", "url": "https://github.com/advisories/GHSA-35jh-r3h4-6jhm"},
        {"type": "WEB", "url": "https://github.com/advisories/GHSA-35jh-r3h4-6jhm"},
    ],
}

WITHDRAWN_VULN = {
    "id": "GHSA-withdrawn-0000-0000",
    "summary": "Withdrawn advisory",
    "withdrawn": "2023-01-01T00:00:00Z",
    "affected": [{"package": {"ecosystem": "npm", "name": "lodash"}, "ranges": []}],
}

CRITICAL_VULN = {
    "id": "GHSA-critical-0000-0000",
    "aliases": [],
    "summary": "Remote code execution in critical-pkg",
    "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}],
    "affected": [
        {
            "package": {"ecosystem": "npm", "name": "critical-pkg"},
            "ranges": [{"type": "SEMVER", "events": [{"introduced": "1.0.0"}, {"fixed": "1.0.1"}]}],
        }
    ],
}

DJANGO_VULN = {
    "id": "PYSEC-2021-100",
    "aliases": ["CVE-2021-33203"],
    "summary": "Potential directory traversal in Django",
    "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:N/A:N"}],
    "affected": [
        {
            "package": {"ecosystem": "PyPI", "name": "Django"},
            "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "3.2"}, {"fixed": "3.2.8"}]}],
        },
        {
            "package": {"ecosystem": "PyPI", "name": "django"},
            "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "3.2.9"}]}],
        },
    ],
    "references": [],
}

GO_VULN = {
    "id": "GO-2021-0113",
    "aliases": ["CVE-2021-38561"],
    "summary": "Out-of-bounds read in golang.org/x/text/language",
    "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H"}],
    "affected": [
        {
            "package": {"ecosystem": "Go", "name": "golang.org/x/text"},
            "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "0.3.7"}]}],
        }
    ],
}

NO_FIX_VULN = {
    "id": "GHSA-nofix-0000-0000-0000",
    "summary": "No fix available yet",
    "database_specific": {"severity": "LOW"},
    "affected": [
        {
            "package": {"ecosystem": "npm", "name": "critical-pkg"},
            "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}]}],
        }
    ],
}


class FakeClient:
    def __init__(self, matches, vulns):
        self.matches = matches
        self.vulns = vulns
        self.queried = []

    def query_packages(self, packages):
        self.queried = list(packages)
        return {key: self.matches.get(key, []) for key in packages}

    def get_vuln(self, vuln_id):
        return self.vulns[vuln_id]


def _standard():
    matches = {
        ("npm", "lodash", "4.17.15"): [LODASH_ID, "GHSA-withdrawn-0000-0000"],
        ("PyPI", "django", "3.2.0"): ["PYSEC-2021-100"],
        ("Go", "golang.org/x/text", "v0.3.6"): ["GO-2021-0113"],
        ("npm", "critical-pkg", "1.0.0"): ["GHSA-critical-0000-0000", "GHSA-nofix-0000-0000-0000"],
    }
    vulns = {
        LODASH_ID: LODASH_VULN,
        "GHSA-withdrawn-0000-0000": WITHDRAWN_VULN,
        "PYSEC-2021-100": DJANGO_VULN,
        "GO-2021-0113": GO_VULN,
        "GHSA-critical-0000-0000": CRITICAL_VULN,
        "GHSA-nofix-0000-0000-0000": NO_FIX_VULN,
    }
    return FakeClient(matches, vulns)


def _standard_deps():
    return [
        Dependency("lodash", "4.17.15", "npm", "a/package-lock.json"),
        Dependency("lodash", "4.17.15", "npm", "b/package-lock.json"),
        Dependency("critical-pkg", "1.0.0", "npm", "a/package-lock.json"),
        Dependency("Django", "3.2.0", "PyPI", "requirements.txt", 3),
        Dependency("golang.org/x/text", "v0.3.6", "Go", "go.mod", 6),
    ]


def test_canonical_names():
    assert canonical_name("PyPI", "Django_REST.framework") == "django-rest-framework"
    assert canonical_name("npm", "Lodash") == "lodash"
    assert canonical_name("Go", "github.com/User/Mod") == "github.com/User/Mod"


def test_aggregate_dedupes_and_keeps_all_locations():
    packages = aggregate(_standard_deps())
    lodash = [p for p in packages if p.name == "lodash"]
    assert len(lodash) == 1
    assert lodash[0].locations == ("a/package-lock.json", "b/package-lock.json")
    assert len(packages) == 4


def test_analyze_full_report():
    client = _standard()
    report = analyze(_standard_deps(), client)

    # Queries use canonical names.
    assert ("PyPI", "django", "3.2.0") in client.queried

    rows = [(f.severity, f.package_name, f.vuln_id) for f in report.findings]
    assert rows[0] == ("critical", "critical-pkg", "GHSA-critical-0000-0000")
    assert rows[3] == ("medium", "Django", "PYSEC-2021-100")
    assert rows[-1] == ("low", "critical-pkg", "GHSA-nofix-0000-0000-0000")
    # Go and lodash are both high (7.5 vs 7.1); score breaks the tie.
    high = [f for f in report.findings if f.severity == "high"]
    assert [f.package_name for f in high] == ["golang.org/x/text", "lodash"]

    by_id = {f.vuln_id: f for f in report.findings}
    assert "GHSA-withdrawn-0000-0000" not in by_id

    lodash = by_id[LODASH_ID]
    assert lodash.score == 7.2
    assert lodash.aliases == ("CVE-2021-23337",)
    assert lodash.next_fixed == "4.17.21"
    assert lodash.locations == ("a/package-lock.json", "b/package-lock.json")
    # Duplicate reference URLs are collapsed.
    assert lodash.references == ("https://github.com/advisories/GHSA-35jh-r3h4-6jhm",)

    django = by_id["PYSEC-2021-100"]
    assert django.severity == "medium"
    assert django.fixed_versions == ("3.2.8", "3.2.9")
    assert django.next_fixed == "3.2.8"
    assert django.locations == ("requirements.txt:3",)

    go = by_id["GO-2021-0113"]
    assert go.severity == "high"
    assert go.score == 7.5
    assert go.next_fixed == "0.3.7"

    nofix = by_id["GHSA-nofix-0000-0000-0000"]
    assert nofix.severity == "low"
    assert nofix.fixed_versions == ()
    assert nofix.next_fixed is None

    assert report.packages_scanned == 4
    assert report.scanned_files == ("a/package-lock.json", "b/package-lock.json", "go.mod", "requirements.txt")
    counts = report.counts()
    assert counts["critical"] == 1
    assert counts["high"] == 2
    assert counts["medium"] == 1
    assert counts["low"] == 1


def test_ignore_matches_ids_and_aliases_case_insensitively():
    client = _standard()
    report = analyze(_standard_deps(), client, ignore=["cve-2021-23337", " ghsa-nofix-0000-0000-0000 "])
    ids = {f.vuln_id for f in report.findings}
    assert LODASH_ID not in ids
    assert "GHSA-nofix-0000-0000-0000" not in ids
    assert report.ignored_ids == ("CVE-2021-23337", "GHSA-NOFIX-0000-0000-0000")


def test_records_for_same_advisory_are_merged():
    # Same Django bug published under two record IDs sharing CVE-2021-33203.
    duplicate = {
        "id": "GHSA-dupe-0000-0000-0000",
        "aliases": ["CVE-2021-33203"],
        "summary": "Directory traversal in Django",
        "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"}],
        "affected": [
            {
                "package": {"ecosystem": "PyPI", "name": "Django"},
                "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "3.2.8"}]}],
            }
        ],
        "references": [],
    }
    client = FakeClient(
        {("PyPI", "django", "3.2.0"): ["PYSEC-2021-100", "GHSA-dupe-0000-0000-0000"]},
        {"PYSEC-2021-100": DJANGO_VULN, "GHSA-dupe-0000-0000-0000": duplicate},
    )
    deps = [Dependency("Django", "3.2.0", "PyPI", "requirements.txt", 3)]

    report = analyze(deps, client)
    assert len(report.findings) == 1
    finding = report.findings[0]
    # The record with the higher score wins and keeps the other ID as an alias.
    assert finding.vuln_id == "GHSA-dupe-0000-0000-0000"
    assert "PYSEC-2021-100" in finding.aliases
    assert "CVE-2021-33203" in finding.aliases

    # Ignoring by the merged-in record ID still drops the finding.
    ignored = analyze(deps, client, ignore=["PYSEC-2021-100"])
    assert ignored.findings == ()


def test_same_vulnerability_on_different_packages_stays_separate():
    client = FakeClient(
        {
            ("npm", "lodash", "4.17.15"): [LODASH_ID],
            ("npm", "critical-pkg", "1.0.0"): [LODASH_ID],
        },
        {LODASH_ID: LODASH_VULN},
    )
    deps = [
        Dependency("lodash", "4.17.15", "npm", "a/package-lock.json"),
        Dependency("critical-pkg", "1.0.0", "npm", "a/package-lock.json"),
    ]
    report = analyze(deps, client)
    assert len(report.findings) == 2
    assert {f.package_name for f in report.findings} == {"lodash", "critical-pkg"}


def test_empty_dependencies_skip_network():
    client = FakeClient({}, {})
    report = analyze([], client)
    assert report.findings == ()
    assert report.packages_scanned == 0
    assert client.queried == []
