"""Lockfile parsers. Each parser returns Dependency records or raises LockfileError."""

from __future__ import annotations

from pathlib import Path
from typing import Callable, Dict, List

from lockvet.errors import LockfileError
from lockvet.models import Dependency
from lockvet.parsers import gomod, npm, requirements

# Defensive ceiling: a lockfile is untrusted input. Anything bigger than this is
# refused instead of being fed into the OSV batch queries.
MAX_DEPENDENCIES = 50_000

PARSERS: Dict[str, Callable[[Path, str], List[Dependency]]] = {
    "npm": npm.parse,
    "requirements": requirements.parse,
    "gomod": gomod.parse,
}

SUPPORTED_FILENAMES = ("package-lock.json", "requirements*.txt", "go.mod")


def parse_file(path: Path, kind: str, source: str) -> List[Dependency]:
    parser = PARSERS.get(kind)
    if parser is None:
        raise LockfileError(f"{source}: no parser registered for lockfile kind {kind!r}")
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise LockfileError(f"{source}: cannot read file: {exc}") from exc
    except UnicodeDecodeError as exc:
        raise LockfileError(f"{source}: file is not valid UTF-8: {exc}") from exc
    dependencies = parser(path, source, text)
    if len(dependencies) > MAX_DEPENDENCIES:
        raise LockfileError(
            f"{source}: {len(dependencies)} dependencies exceeds the {MAX_DEPENDENCIES} limit"
        )
    return dependencies
