import json

from lockvet.cli import main

VULN = {
    "id": "GHSA-35jh-r3h4-6jhm",
    "aliases": ["CVE-2021-23337"],
    "summary": "Command Injection in lodash",
    "database_specific": {"severity": "HIGH"},
    "affected": [
        {
            "package": {"ecosystem": "npm", "name": "lodash"},
            "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "4.17.21"}]}],
        }
    ],
}

LOCKFILE = {
    "name": "cli-fixture",
    "lockfileVersion": 3,
    "packages": {"node_modules/lodash": {"version": "4.17.15"}},
}


class FakeClient:
    def __init__(self, vulnerable=True):
        self.matches = {("npm", "lodash", "4.17.15"): ["GHSA-35jh-r3h4-6jhm"]} if vulnerable else {}
        self.calls = 0

    def query_packages(self, packages):
        self.calls += 1
        return {key: self.matches.get(key, []) for key in packages}

    def get_vuln(self, vuln_id):
        return VULN


def _project(tmp_path, vulnerable=True):
    (tmp_path / "package-lock.json").write_text(json.dumps(LOCKFILE), encoding="utf-8")
    return lambda timeout: FakeClient(vulnerable)


def test_scan_json_exit_code_and_summary(tmp_path, capsys):
    factory = _project(tmp_path)
    code = main(["scan", str(tmp_path), "--format", "json"], client_factory=factory)
    captured = capsys.readouterr()
    assert code == 1
    data = json.loads(captured.out)
    assert data["vulnerabilities"][0]["id"] == "GHSA-35jh-r3h4-6jhm"
    assert data["vulnerabilities"][0]["nextFixed"] == "4.17.21"
    assert "1 high" in captured.err
    assert "lockvet:" in captured.err


def test_scan_fail_on_threshold(tmp_path, capsys):
    factory = _project(tmp_path)
    assert main(["scan", str(tmp_path), "--fail-on", "critical"], client_factory=factory) == 0
    capsys.readouterr()
    assert main(["scan", str(tmp_path), "--fail-on", "any"], client_factory=factory) == 1
    capsys.readouterr()
    assert main(["scan", str(tmp_path), "--fail-on", "never"], client_factory=factory) == 0


def test_scan_ignore_by_alias(tmp_path, capsys):
    factory = _project(tmp_path)
    code = main(["scan", str(tmp_path), "--format", "json", "--ignore", "cve-2021-23337"], client_factory=factory)
    captured = capsys.readouterr()
    assert code == 0
    assert json.loads(captured.out)["vulnerabilities"] == []


def test_scan_table_clean(tmp_path, capsys):
    factory = _project(tmp_path, vulnerable=False)
    code = main(["scan", str(tmp_path), "--no-color"], client_factory=factory)
    captured = capsys.readouterr()
    assert code == 0
    assert "No known vulnerabilities found (1 packages scanned, 1 lockfile)." in captured.out
    assert captured.err == ""


def test_scan_table_vulnerable(tmp_path, capsys):
    factory = _project(tmp_path)
    code = main(["scan", str(tmp_path)], client_factory=factory)
    captured = capsys.readouterr()
    assert code == 1
    assert "SEVERITY" in captured.out
    assert "lodash" in captured.out
    assert "GHSA-35jh-r3h4-6jhm" in captured.out
    assert "\x1b[" not in captured.out  # captured stdout is not a tty


def test_scan_sarif_written_to_file(tmp_path, capsys):
    factory = _project(tmp_path)
    out_file = tmp_path / "lockvet.sarif"
    code = main(["scan", str(tmp_path), "--format", "sarif", "-o", str(out_file)], client_factory=factory)
    captured = capsys.readouterr()
    assert code == 1
    assert captured.out == ""
    sarif = json.loads(out_file.read_text(encoding="utf-8"))
    assert sarif["version"] == "2.1.0"
    assert sarif["runs"][0]["results"][0]["ruleId"] == "GHSA-35jh-r3h4-6jhm"
    assert "written" not in captured.err  # summary goes to stderr, not the artifact
    assert "1 high" in captured.err


def test_sbom_command(tmp_path, capsys):
    _project(tmp_path)
    out_file = tmp_path / "sbom.json"
    code = main(["sbom", str(tmp_path), "-o", str(out_file)])
    captured = capsys.readouterr()
    assert code == 0
    bom = json.loads(out_file.read_text(encoding="utf-8"))
    assert bom["bomFormat"] == "CycloneDX"
    assert bom["components"][0]["purl"] == "pkg:npm/lodash@4.17.15"
    assert "1 components" in captured.err
    assert str(out_file) in captured.err


def test_missing_and_unsupported_paths(tmp_path, capsys):
    code = main(["scan", str(tmp_path / "missing")])
    assert code == 2
    assert "does not exist" in capsys.readouterr().err

    (tmp_path / "Cargo.lock").write_text("", encoding="utf-8")
    code = main(["scan", str(tmp_path / "Cargo.lock")])
    assert code == 2
    assert "unsupported lockfile name" in capsys.readouterr().err

    empty = tmp_path / "empty"
    empty.mkdir()
    code = main(["scan", str(empty)])
    assert code == 2
    assert "no supported lockfiles" in capsys.readouterr().err


def test_broken_lockfile_exits_2(tmp_path, capsys):
    (tmp_path / "package-lock.json").write_text('{"packages": ', encoding="utf-8")
    code = main(["scan", str(tmp_path)])
    captured = capsys.readouterr()
    assert code == 2
    assert "invalid JSON" in captured.err
    assert captured.out == ""


def test_exclude_skips_broken_lockfiles_before_parsing(tmp_path, capsys):
    factory = _project(tmp_path)
    for folder in ("examples/nested", "tests/fixtures"):
        path = tmp_path / folder / "package-lock.json"
        path.parent.mkdir(parents=True)
        path.write_text("not JSON", encoding="utf-8")

    args = [str(tmp_path), "--exclude", "examples/**", "--exclude", "tests/fixtures/**"]
    assert main(["scan", *args, "--format", "json"], client_factory=factory) == 1
    findings = json.loads(capsys.readouterr().out)["vulnerabilities"]
    assert [item["id"] for item in findings] == [VULN["id"]]
    assert main(["sbom", *args]) == 0
    components = json.loads(capsys.readouterr().out)["components"]
    assert [item["name"] for item in components] == ["lodash"]
