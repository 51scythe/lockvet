from pathlib import Path

import pytest

from lockvet.discovery import classify, discover
from lockvet.parsers import LockfileError, parse_file

FIXTURES = Path(__file__).parent / "fixtures"


def _parse(relative: str):
    path = FIXTURES / relative
    return parse_file(path, classify(path.name), relative)


def test_npm_v3_flat_packages():
    deps = _parse("app-v3/package-lock.json")
    names = {(d.name, d.version) for d in deps}
    assert ("lodash", "4.17.15") in names
    assert ("chalk", "4.1.2") in names
    assert ("@scope/alpha", "2.1.0") in names
    # Nested install path resolves to the inner package name.
    assert ("tiny-dep", "0.0.3") in names
    # Workspace source entries without node_modules are not registry deps.
    assert all("workspace-a" not in d.name for d in deps)
    assert all(d.ecosystem == "npm" for d in deps)


def test_npm_v1_nested_dependencies():
    deps = _parse("app-v1/package-lock.json")
    found = [(d.name, d.version) for d in deps]
    assert ("minimist", "1.2.0") in found
    assert ("mkdirp", "0.5.1") in found
    assert ("minimist", "0.0.8") in found
    assert len(found) == 3


def test_npm_invalid_json_reports_line():
    with pytest.raises(LockfileError) as excinfo:
        path = FIXTURES / "broken" / "package-lock.json"
        parse_file(path, "npm", "broken/package-lock.json")
    assert "broken/package-lock.json: invalid JSON at line" in str(excinfo.value)


def test_requirements_pinned_only():
    deps = _parse("requirements/requirements.txt")
    found = {d.name: (d.version, d.line) for d in deps}
    assert found["requests"] == ("2.19.0", 2)
    assert found["Django"] == ("3.2.0", 3)
    assert found["Flask"] == ("0.12.2", 4)
    assert found["urllib3"] == ("1.26.5", 5)
    # Ranges, editable installs, options and wildcard pins are skipped.
    assert set(found) == {"requests", "Django", "Flask", "urllib3"}


def test_gomod_require_blocks_and_single_lines():
    deps = _parse("gomod/go.mod")
    found = {(d.name, d.version, d.line) for d in deps}
    assert ("golang.org/x/text", "v0.3.6", 6) in found
    assert ("github.com/gin-gonic/gin", "v1.6.0", 7) in found
    assert ("example.com/localpkg", "v0.0.0", 8) in found
    assert ("github.com/stretchr/testify", "v1.4.0", 11) in found
    # replace / exclude blocks must not leak in.
    assert all("old/mod" not in d.name and "bad/mod" not in d.name for d in deps)


def test_classify():
    assert classify("package-lock.json") == "npm"
    assert classify("requirements.txt") == "requirements"
    assert classify("requirements-dev.txt") == "requirements"
    assert classify("go.mod") == "gomod"
    assert classify("requirements.in") is None
    assert classify("Cargo.lock") is None


def test_discover_walks_dirs_and_skips_vendor_trees(tmp_path):
    (tmp_path / "app").mkdir()
    (tmp_path / "app" / "package-lock.json").write_text("{}", encoding="utf-8")
    skipped = tmp_path / "node_modules" / "x"
    skipped.mkdir(parents=True)
    (skipped / "package-lock.json").write_text("{}", encoding="utf-8")
    (tmp_path / ".git").mkdir()
    (tmp_path / ".git" / "go.mod").write_text("", encoding="utf-8")

    found = discover([str(tmp_path)])
    sources = [source for _, _, source in found]
    assert len(found) == 1
    assert sources[0].endswith("app/package-lock.json")


def test_discover_errors(tmp_path):
    with pytest.raises(LockfileError, match="does not exist"):
        discover([str(tmp_path / "nope")])
    with pytest.raises(LockfileError, match="unsupported lockfile name"):
        (tmp_path / "Cargo.lock").write_text("", encoding="utf-8")
        discover([str(tmp_path / "Cargo.lock")])
    with pytest.raises(LockfileError, match="no supported lockfiles"):
        discover([str(tmp_path)])


def test_exclude_is_relative_to_each_root_and_applies_to_explicit_files(tmp_path):
    roots = [tmp_path / "one", tmp_path / "two"]
    for root in roots:
        (root / "demo").mkdir(parents=True)
        (root / "demo" / "go.mod").touch()
        (root / "requirements-dev.txt").touch()
        (root / "go.mod").touch()

    paths = [str(root) for root in roots] + [str(roots[0] / "requirements-dev.txt")]
    found = discover(paths, exclude=["demo/**", "requirements-*.txt"])
    assert [path for path, _, _ in found] == [root / "go.mod" for root in roots]
    with pytest.raises(LockfileError, match="no supported lockfiles"):
        discover([str(roots[0])], exclude=["*.txt", "go.mod"])


def test_directory_glob_does_not_exclude_root_files(tmp_path):
    (tmp_path / "go.mod").touch()
    (tmp_path / "sub").mkdir()
    (tmp_path / "sub" / "go.mod").touch()
    found = discover([str(tmp_path)], exclude=["*/**"])
    assert [path for path, _, _ in found] == [tmp_path / "go.mod"]


def test_bare_pattern_excludes_a_search_root(tmp_path):
    for name in ("examples", "app"):
        (tmp_path / name).mkdir()
        (tmp_path / name / "go.mod").touch()
    roots = [str(tmp_path / name) for name in ("examples", "app")]
    found = discover(roots, exclude=["exam*"])
    assert [path for path, _, _ in found] == [tmp_path / "app" / "go.mod"]


def test_dot_slash_pattern_stays_relative_to_the_root(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    Path("go.mod").touch()
    Path("sub").mkdir()
    Path("sub/go.mod").touch()
    found = discover([".", "./go.mod"], exclude=["./go.mod"])
    assert [path for path, _, _ in found] == [Path("sub/go.mod")]
