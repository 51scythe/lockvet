"""Locate supported lockfiles under the paths given on the command line."""

from __future__ import annotations

import os
import re
from fnmatch import fnmatchcase
from pathlib import Path
from typing import List, Sequence, Tuple

from lockvet.errors import LockfileError
from lockvet.parsers import SUPPORTED_FILENAMES

# Never descend into these: dependency trees, VCS data, build output, environments.
SKIP_DIRS = frozenset(
    {
        ".git",
        ".hg",
        ".svn",
        "node_modules",
        "vendor",
        ".venv",
        "venv",
        ".tox",
        ".nox",
        "__pycache__",
        ".mypy_cache",
        ".pytest_cache",
        ".ruff_cache",
        "dist",
        "build",
        "target",
    }
)

_REQUIREMENTS_RE = re.compile(r"^requirements.*\.txt$", re.IGNORECASE)


def classify(filename: str) -> str | None:
    if filename == "package-lock.json":
        return "npm"
    if filename == "go.mod":
        return "gomod"
    if _REQUIREMENTS_RE.match(filename):
        return "requirements"
    return None


def _display_path(path: Path) -> str:
    # Forward slashes keep report output stable across Windows and POSIX.
    return path.as_posix()


def _excluded(path: Path, patterns: Sequence[str], *, directory: bool = False) -> bool:
    for pattern in patterns:
        candidate = path.as_posix() if "/" in pattern else path.name
        # Path drops leading "./"; keep the slash's root-relative meaning above.
        while pattern.startswith("./"):
            pattern = pattern[2:]
        if fnmatchcase(candidate, pattern):
            return True
        if directory and pattern.endswith("/**") and fnmatchcase(candidate, pattern[:-3]):
            return True
    return False


def discover(
    paths: Sequence[str], exclude: Sequence[str] = ()
) -> List[Tuple[Path, str, str]]:
    """Return (absolute path, parser kind, display source) for every lockfile found."""
    found: List[Tuple[Path, str, str]] = []
    seen = set()

    def add(file_path: Path, kind: str) -> None:
        resolved = file_path.resolve()
        if resolved in seen:
            return
        seen.add(resolved)
        found.append((file_path, kind, _display_path(file_path)))

    root_patterns = [pattern for pattern in exclude if "/" not in pattern]
    for raw in paths:
        target = Path(raw)
        if not target.exists():
            raise LockfileError(f"path does not exist: {raw}")
        if target.is_file():
            if _excluded(target, exclude):
                continue
            kind = classify(target.name)
            if kind is None:
                supported = ", ".join(SUPPORTED_FILENAMES)
                raise LockfileError(
                    f"{raw}: unsupported lockfile name (supported: {supported})"
                )
            add(target, kind)
            continue

        if root_patterns and _excluded(target.absolute(), root_patterns):
            continue
        for root, dirnames, filenames in os.walk(target):
            relative = Path(root).relative_to(target)
            dirnames[:] = sorted(
                d for d in dirnames
                if d not in SKIP_DIRS and not _excluded(relative / d, exclude, directory=True)
            )
            for filename in sorted(filenames):
                kind = classify(filename)
                if kind is not None and not _excluded(relative / filename, exclude):
                    add(Path(root) / filename, kind)

    if not found:
        supported = ", ".join(SUPPORTED_FILENAMES)
        where = ", ".join(paths) if paths else "."
        raise LockfileError(f"no supported lockfiles found under {where} (looked for: {supported})")

    return found
